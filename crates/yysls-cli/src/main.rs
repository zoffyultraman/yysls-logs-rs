//! Offline CLI tool for inspecting, packing, preparsing, verifying configs,
//! and golden-diffing `.parsed.yylogs` packages against upstream Electron/Node output.

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use yysls_domain::policy::DomainContext;
use yysls_proto::descriptor::GateClientSchema;
use yysls_proto::schema_dict::SchemaDictionary;
use yysls_storage::battle_selection::{export_filtered_reader_to_package, inspect_reader_battles};
use yysls_storage::preparser::{ActivityLeadInsConfig, build_parsed_package_from_reader};
use yysls_storage::yylogs_pack::{
    PARSED_META_FILE, PARSED_MODE, SourceReader, UploadFormatLimits, create_upload_package,
    open_package_index,
};

fn usage() -> &'static str {
    "Usage:
  yysls-cli verify-config
  yysls-cli inspect <capture-dir | file.yylogs>
  yysls-cli pack <capture-dir | raw.yylogs> <out.yylogs> [--fights p1,p2]
  yysls-cli preparse <capture-dir | raw.yylogs> <out.parsed.yylogs> [--fights p1,p2]
  yysls-cli diff-parsed <a.parsed.yylogs> <b.parsed.yylogs>"
}

fn parse_fights_flag(args: &[String]) -> Option<Vec<String>> {
    for i in 0..args.len() {
        if args[i] == "--fights" {
            if let Some(val) = args.get(i + 1) {
                let list: Vec<String> = val
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !list.is_empty() {
                    return Some(list);
                }
            }
        }
    }
    None
}

fn cmd_verify_config() -> Result<()> {
    let res_dir = yysls_config::resolve_resources_dir()?;
    println!("resources dir: {}", res_dir.display());
    yysls_config::verify_core_digests(&res_dir)?;
    println!("core digests: OK (5 pinned files verified)");

    let domain = DomainContext::load(&res_dir)?;
    println!(
        "domain policy: {} (sha256={}, shared_rules={}, personal_rules={})",
        domain.policy.id,
        domain.policy_sha256,
        domain.rules_by_id.len(),
        domain.personal_buff_ids.len()
    );

    let schema = GateClientSchema::load_from_resources(&res_dir)?;
    println!("protobuf schema: {} IGateClient methods", schema.method_count());

    let dict = SchemaDictionary::load_for_build(&res_dir, None, None)?;
    println!(
        "schema dictionary: {} (preset_count={}, sha256={})",
        dict.profile_id, dict.preset_count, dict.sha256
    );

    let limits = UploadFormatLimits::load(&res_dir)?;
    let act = ActivityLeadInsConfig::load(&res_dir)?;
    println!(
        "storage limits: max_files={}, activity_rules={}",
        limits.file_count,
        act.rules.len()
    );
    Ok(())
}

fn cmd_inspect(input: &PathBuf) -> Result<()> {
    let res_dir = yysls_config::resolve_resources_dir()?;
    let domain = DomainContext::load(&res_dir)?;
    let limits = UploadFormatLimits::load(&res_dir)?;
    let reader = SourceReader::open(input, true, limits)?;
    let mut warnings = Vec::new();
    let res = inspect_reader_battles(&reader, &domain, &mut warnings)?;

    println!(
        "source: {} | mode: {} | battles: {}",
        input.display(),
        res.mode,
        res.total_battles
    );
    for b in &res.battles {
        println!(
            "  #{:<3} [{}] {:<28} | {:<9} | {:<4} | {:>4}s | {:>2}p | {}",
            b.index,
            b.path,
            b.name,
            b.difficulty_mode,
            b.outcome,
            b.duration_sec,
            b.players,
            b.start_time_text
        );
    }
    if !warnings.is_empty() {
        println!("warnings: {}", warnings.len());
    }
    Ok(())
}

fn cmd_pack(input: &PathBuf, output: &PathBuf, fights: Option<Vec<String>>) -> Result<()> {
    let res_dir = yysls_config::resolve_resources_dir()?;
    let domain = DomainContext::load(&res_dir)?;
    let limits = UploadFormatLimits::load(&res_dir)?;

    if fights.is_none() && input.is_dir() {
        let built = create_upload_package(input, output, true, limits, |done, total, file| {
            println!("[{done}/{total}] {file}");
        })?;
        println!(
            "packed raw package: {} ({} files, {} raw -> {} gz bytes)",
            built.path.display(),
            built.files,
            built.raw_bytes,
            built.bytes
        );
    } else {
        let reader = SourceReader::open(input, true, limits)?;
        let res = export_filtered_reader_to_package(
            &reader,
            output,
            &domain,
            fights.as_deref(),
            |done, total, file| println!("[{done}/{total}] {file}"),
        )?;
        println!(
            "packed filtered package: {} ({}/{} fights, {} files, {} -> {} bytes)",
            res.package.path.display(),
            res.selected_fights,
            res.total_fights,
            res.package.files,
            res.package.raw_bytes,
            res.package.bytes
        );
    }
    Ok(())
}

fn cmd_preparse(input: &PathBuf, output: &PathBuf, fights: Option<Vec<String>>) -> Result<()> {
    let res_dir = yysls_config::resolve_resources_dir()?;
    let domain = Arc::new(DomainContext::load(&res_dir)?);
    let limits = UploadFormatLimits::load(&res_dir)?;
    let act_cfg = ActivityLeadInsConfig::load(&res_dir)?;
    let reader = SourceReader::open(input, true, limits)?;

    let res = build_parsed_package_from_reader(
        &reader,
        output,
        &domain,
        &act_cfg,
        fights.as_deref(),
        |done, total, msg| println!("[{done}/{total}] {msg}"),
    )?;
    println!(
        "preparsed package: {} (mode={}, {}/{} fights, {} files, {} -> {} bytes)",
        res.package.path.display(),
        res.package.mode,
        res.selected_fights,
        res.total_fights,
        res.package.files,
        res.package.raw_bytes,
        res.package.bytes
    );
    Ok(())
}

fn load_parsed_fight_counts(
    pkg: &yysls_storage::yylogs_pack::YylogsPackageIndex,
    fight_idx: usize,
) -> Result<(Value, BTreeMap<String, usize>)> {
    let rel = format!("parsed/fights/{fight_idx}.jsonl");
    let raw = pkg
        .read_member_bytes(&rel, true)?
        .with_context(|| format!("missing {rel}"))?;
    let text = String::from_utf8(raw)?;
    let mut head = Value::Null;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(trimmed)?;
        let sec = v.get("section").and_then(|s| s.as_str()).unwrap_or("");
        if sec == "head" {
            head = v.get("fight").cloned().unwrap_or(Value::Null);
        } else if let Some(items) = v.get("items").and_then(|a| a.as_array()) {
            *counts.entry(sec.to_string()).or_insert(0) += items.len();
        }
    }
    Ok((head, counts))
}

fn cmd_diff_parsed(a_path: &PathBuf, b_path: &PathBuf) -> Result<()> {
    let res_dir = yysls_config::resolve_resources_dir()?;
    let limits = UploadFormatLimits::load(&res_dir)?;
    let a = open_package_index(a_path, &limits)?;
    let b = open_package_index(b_path, &limits)?;
    if a.mode != PARSED_MODE || b.mode != PARSED_MODE {
        bail!("both files must be parsed-v1 (.parsed.yylogs) packages");
    }

    let meta_a: Value =
        serde_json::from_slice(&a.read_member_bytes(PARSED_META_FILE, true)?.unwrap())?;
    let meta_b: Value =
        serde_json::from_slice(&b.read_member_bytes(PARSED_META_FILE, true)?.unwrap())?;

    let fa = meta_a["fights"].as_array().context("missing fights in A")?;
    let fb = meta_b["fights"].as_array().context("missing fights in B")?;
    let mut diffs = Vec::new();
    if fa.len() != fb.len() {
        diffs.push(format!("fightCount mismatch: A={} vs B={}", fa.len(), fb.len()));
    }

    let n = fa.len().min(fb.len());
    for i in 0..n {
        let fid = i + 1;
        let (ha, ca) = load_parsed_fight_counts(&a, fid)?;
        let (hb, cb) = load_parsed_fight_counts(&b, fid)?;
        for field in ["name", "startTime", "endTime", "preStartHits"] {
            if ha.get(field) != hb.get(field) {
                diffs.push(format!(
                    "fight #{fid} {field}: A={:?} vs B={:?}",
                    ha.get(field),
                    hb.get(field)
                ));
            }
        }
        if ha.pointer("/outcome/result") != hb.pointer("/outcome/result") {
            diffs.push(format!(
                "fight #{fid} outcome: A={:?} vs B={:?}",
                ha.pointer("/outcome/result"),
                hb.pointer("/outcome/result")
            ));
        }
        if ha.pointer("/difficulty/mode") != hb.pointer("/difficulty/mode") {
            diffs.push(format!(
                "fight #{fid} difficulty: A={:?} vs B={:?}",
                ha.pointer("/difficulty/mode"),
                hb.pointer("/difficulty/mode")
            ));
        }
        if ca != cb {
            diffs.push(format!("fight #{fid} section counts: A={ca:?} vs B={cb:?}"));
        }

        // Compare rDPS actor totals within 1e-6 tolerance if both estimated
        if ha.pointer("/finalAttribution/status").and_then(|v| v.as_str()) == Some("estimated")
            && hb.pointer("/finalAttribution/status").and_then(|v| v.as_str()) == Some("estimated")
        {
            if let (Some(aa), Some(ab)) = (
                ha.pointer("/finalAttribution/actors").and_then(|v| v.as_array()),
                hb.pointer("/finalAttribution/actors").and_then(|v| v.as_array()),
            ) {
                let map_b: BTreeMap<&str, &Value> = ab
                    .iter()
                    .filter_map(|x| x.get("id").and_then(|v| v.as_str()).map(|id| (id, x)))
                    .collect();
                for row_a in aa {
                    let id = row_a.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let Some(&row_b) = map_b.get(id) else {
                        diffs.push(format!("fight #{fid} actor {id} missing in B"));
                        continue;
                    };
                    for metric in ["damage", "externalGain", "externalGiven"] {
                        let va = row_a.get(metric).and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let vb = row_b.get(metric).and_then(|v| v.as_f64()).unwrap_or(0.0);
                        if (va - vb).abs() > 1e-6 * va.abs().max(vb.abs()).max(1.0) {
                            diffs.push(format!(
                                "fight #{fid} actor {id} {metric}: A={va:.6} vs B={vb:.6}"
                            ));
                        }
                    }
                }
            }
        }
    }

    if diffs.is_empty() {
        println!("MATCH: {n} fights identical across metadata, section counts, and rDPS totals.");
        Ok(())
    } else {
        for d in &diffs {
            eprintln!("DIFF: {d}");
        }
        bail!("{} differences detected", diffs.len());
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        eprintln!("{}", usage());
        std::process::exit(2);
    };
    match cmd {
        "verify-config" => cmd_verify_config(),
        "inspect" => {
            let input = args.get(1).map(PathBuf::from).context(usage())?;
            cmd_inspect(&input)
        }
        "pack" => {
            let input = args.get(1).map(PathBuf::from).context(usage())?;
            let output = args.get(2).map(PathBuf::from).context(usage())?;
            let fights = parse_fights_flag(&args[3..]);
            cmd_pack(&input, &output, fights)
        }
        "preparse" => {
            let input = args.get(1).map(PathBuf::from).context(usage())?;
            let output = args.get(2).map(PathBuf::from).context(usage())?;
            let fights = parse_fights_flag(&args[3..]);
            cmd_preparse(&input, &output, fights)
        }
        "diff-parsed" => {
            let a = args.get(1).map(PathBuf::from).context(usage())?;
            let b = args.get(2).map(PathBuf::from).context(usage())?;
            cmd_diff_parsed(&a, &b)
        }
        _ => {
            eprintln!("{}", usage());
            std::process::exit(2);
        }
    }
}
