//! Offline CLI tool for inspecting, packing, preparsing, verifying configs,
//! and golden-diffing `.parsed.yylogs` packages against upstream Electron/Node output.

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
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

fn parse_fights_csv(raw: &str) -> Result<Vec<String>> {
    let list: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() {
        bail!("--fights requires at least one non-empty fight key\n{}", usage());
    }
    Ok(list)
}

fn parse_fights_flag(args: &[String]) -> Result<Option<Vec<String>>> {
    let mut selected: Option<Vec<String>> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--fights" {
            let Some(val) = args.get(i + 1) else {
                bail!("missing value for --fights\n{}", usage());
            };
            if val.trim_start().starts_with("--") {
                bail!("missing value for --fights (got flag '{val}')\n{}", usage());
            }
            let list = parse_fights_csv(val)?;
            selected.get_or_insert_with(Vec::new).extend(list);
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--fights=") {
            let list = parse_fights_csv(val)?;
            selected.get_or_insert_with(Vec::new).extend(list);
            i += 1;
        } else {
            bail!("unrecognized argument '{arg}'\n{}", usage());
        }
    }
    Ok(selected)
}

fn ensure_core_digests_verified(report: &yysls_config::DigestVerificationReport) -> Result<()> {
    if !report.all_verified {
        bail!(
            "core digest verification failed: {}",
            report
                .error
                .as_deref()
                .unwrap_or("unknown digest mismatch")
        );
    }
    Ok(())
}

fn format_domain_policy_lines(domain: &DomainContext) -> (String, String) {
    let legacy = format!(
        "domain policy (legacy): {} (sha256={}, shared_rules={}, personal_rules={})",
        domain.policy.id,
        domain.policy_sha256,
        domain.rules_by_id.len(),
        domain.personal_buff_ids.len()
    );
    let v49 = domain.rdps_20261225();
    let current = format!(
        "domain policy (20261225): {} (sha256={}, shared_rules={}, personal_rules={})",
        v49.policy.id,
        v49.policy_sha256,
        v49.rules_by_id.len(),
        v49.personal_buff_ids.len()
    );
    (legacy, current)
}

fn cmd_verify_config() -> Result<()> {
    let res_dir = yysls_config::resolve_resources_dir()?;
    println!("resources dir: {}", res_dir.display());
    let report = yysls_config::verify_core_digests(&res_dir)?;
    ensure_core_digests_verified(&report)?;
    println!(
        "core digests: OK ({} pinned files verified)",
        report.checked_files
    );

    let domain = DomainContext::load(&res_dir)?;
    let (legacy_policy, current_policy) = format_domain_policy_lines(&domain);
    println!("{legacy_policy}");
    println!("{current_policy}");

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

fn admit_verified_reader_presets(
    reader: &SourceReader,
    res_dir: &std::path::Path,
    domain: &DomainContext,
) {
    for verified in yysls_memory::collect_verified_presets_from_reader(reader, res_dir) {
        domain.admit_verified_remote_preset(
            verified.schema_preset,
            verified.game_data_sha256.as_deref(),
        );
    }
}

fn cmd_inspect(input: &PathBuf) -> Result<()> {
    let res_dir = yysls_config::resolve_resources_dir()?;
    let domain = DomainContext::load(&res_dir)?;
    let limits = UploadFormatLimits::load(&res_dir)?;
    let reader = SourceReader::open(input, true, limits)?;
    admit_verified_reader_presets(&reader, &res_dir, &domain);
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
        admit_verified_reader_presets(&reader, &res_dir, &domain);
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
    admit_verified_reader_presets(&reader, &res_dir, &domain);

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

fn diff_parsed_fight(
    fid: usize,
    ha: &Value,
    ca: &BTreeMap<String, usize>,
    hb: &Value,
    cb: &BTreeMap<String, usize>,
    diffs: &mut Vec<String>,
) {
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

    let status_a = ha.pointer("/finalAttribution/status");
    let status_b = hb.pointer("/finalAttribution/status");
    if status_a != status_b {
        diffs.push(format!(
            "fight #{fid} finalAttribution.status: A={status_a:?} vs B={status_b:?}"
        ));
    }

    // Compare rDPS actor totals within 1e-6 tolerance if both estimated
    if status_a.and_then(|v| v.as_str()) == Some("estimated")
        && status_b.and_then(|v| v.as_str()) == Some("estimated")
    {
        match (
            ha.pointer("/finalAttribution/actors")
                .and_then(|v| v.as_array()),
            hb.pointer("/finalAttribution/actors")
                .and_then(|v| v.as_array()),
        ) {
            (Some(aa), Some(ab)) => {
                let ids_a: BTreeSet<&str> = aa
                    .iter()
                    .filter_map(|x| x.get("id").and_then(|v| v.as_str()))
                    .collect();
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
                for row_b in ab {
                    let id = row_b.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    if !ids_a.contains(id) {
                        diffs.push(format!("fight #{fid} actor {id} missing in A"));
                    }
                }
            }
            (None, None) => {}
            (aa, ab) => {
                diffs.push(format!(
                    "fight #{fid} finalAttribution.actors presence mismatch: A={} vs B={}",
                    aa.is_some(),
                    ab.is_some()
                ));
            }
        }
    }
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
        diff_parsed_fight(fid, &ha, &ca, &hb, &cb, &mut diffs);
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
            let fights = parse_fights_flag(&args[3..])?;
            cmd_pack(&input, &output, fights)
        }
        "preparse" => {
            let input = args.get(1).map(PathBuf::from).context(usage())?;
            let output = args.get(2).map(PathBuf::from).context(usage())?;
            let fights = parse_fights_flag(&args[3..])?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn verify_config_rejects_unverified_digest_report() {
        let ok_report = yysls_config::DigestVerificationReport {
            policy_id: "p1".to_string(),
            policy_sha256: "a".repeat(64),
            all_verified: true,
            checked_files: 5,
            error: None,
        };
        assert!(ensure_core_digests_verified(&ok_report).is_ok());

        let bad_report = yysls_config::DigestVerificationReport {
            policy_id: "p1".to_string(),
            policy_sha256: "a".repeat(64),
            all_verified: false,
            checked_files: 5,
            error: Some("SHA-256 mismatch for common.proto.descriptor.bin".to_string()),
        };
        let err = ensure_core_digests_verified(&bad_report).unwrap_err();
        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn diff_parsed_fight_checks_attribution_status_and_bidirectional_actors() {
        let counts = BTreeMap::new();
        let make_head = |status: Value, actors: Value| {
            json!({
                "name": "Boss",
                "startTime": 0,
                "endTime": 10_000,
                "preStartHits": 0,
                "outcome": { "result": "kill" },
                "difficulty": { "mode": "normal" },
                "finalAttribution": {
                    "status": status,
                    "actors": actors,
                }
            })
        };

        // 1. finalAttribution.status mismatch ("estimated" vs "unavailable" and vs null)
        let a_est = make_head(
            json!("estimated"),
            json!([{ "id": "p1", "damage": 100.0, "externalGain": 10.0, "externalGiven": 0.0 }]),
        );
        let b_unavail = make_head(json!("unavailable"), json!([]));
        let mut diffs = Vec::new();
        diff_parsed_fight(1, &a_est, &counts, &b_unavail, &counts, &mut diffs);
        assert!(
            diffs.iter().any(|d| d.contains("finalAttribution.status")),
            "expected status diff, got {diffs:?}"
        );

        let b_null_attr = json!({
            "name": "Boss",
            "startTime": 0,
            "endTime": 10_000,
            "preStartHits": 0,
            "outcome": { "result": "kill" },
            "difficulty": { "mode": "normal" },
            "finalAttribution": null
        });
        let mut diffs_null = Vec::new();
        diff_parsed_fight(1, &a_est, &counts, &b_null_attr, &counts, &mut diffs_null);
        assert!(
            diffs_null
                .iter()
                .any(|d| d.contains("finalAttribution.status")),
            "expected status diff against null attribution, got {diffs_null:?}"
        );

        // 2. Bidirectional actor check: extra actor in B absent from A must emit diff
        let b_extra = make_head(
            json!("estimated"),
            json!([
                { "id": "p1", "damage": 100.0, "externalGain": 10.0, "externalGiven": 0.0 },
                { "id": "p2", "damage": 50.0, "externalGain": 0.0, "externalGiven": 10.0 }
            ]),
        );
        let mut diffs_ab = Vec::new();
        diff_parsed_fight(1, &a_est, &counts, &b_extra, &counts, &mut diffs_ab);
        assert!(
            diffs_ab.iter().any(|d| d.contains("actor p2 missing in A")),
            "expected extra actor in B to be reported, got {diffs_ab:?}"
        );

        let mut diffs_ba = Vec::new();
        diff_parsed_fight(1, &b_extra, &counts, &a_est, &counts, &mut diffs_ba);
        assert!(
            diffs_ba.iter().any(|d| d.contains("actor p2 missing in B")),
            "expected missing actor in B to be reported, got {diffs_ba:?}"
        );

        // 3. Identical estimated fights produce zero diffs
        let mut diffs_eq = Vec::new();
        diff_parsed_fight(1, &b_extra, &counts, &b_extra, &counts, &mut diffs_eq);
        assert!(diffs_eq.is_empty(), "expected no diffs, got {diffs_eq:?}");
    }

    #[test]
    fn verify_config_formats_both_legacy_and_20261225_policies() {
        let res_dir = yysls_config::resolve_resources_dir().unwrap();
        let domain = DomainContext::load(&res_dir).unwrap();
        let (legacy_line, current_line) = format_domain_policy_lines(&domain);

        assert!(
            legacy_line.contains("yysls-cn-simple-rdps-20261108-v48"),
            "missing legacy policy id in: {legacy_line}"
        );
        assert!(
            legacy_line.contains(&domain.policy_sha256),
            "missing legacy sha256 in: {legacy_line}"
        );
        assert!(
            legacy_line.contains(&format!("shared_rules={}", domain.rules_by_id.len())),
            "missing legacy shared_rules in: {legacy_line}"
        );
        assert!(
            legacy_line.contains(&format!("personal_rules={}", domain.personal_buff_ids.len())),
            "missing legacy personal_rules in: {legacy_line}"
        );

        let v49 = domain.rdps_20261225();
        assert!(
            current_line.contains("yysls-cn-simple-rdps-20261225-v49"),
            "missing 20261225 policy id in: {current_line}"
        );
        assert!(
            current_line.contains(&v49.policy_sha256),
            "missing 20261225 sha256 in: {current_line}"
        );
        assert_eq!(v49.rules_by_id.len(), 34);
        assert!(
            current_line.contains(&format!("shared_rules={}", v49.rules_by_id.len())),
            "missing 20261225 shared_rules in: {current_line}"
        );
        assert!(
            current_line.contains(&format!("personal_rules={}", v49.personal_buff_ids.len())),
            "missing 20261225 personal_rules in: {current_line}"
        );
    }

    #[test]
    fn parse_fights_flag_accepts_space_and_equals_and_rejects_empty_or_unknown_args() {
        let to_args = |items: &[&str]| -> Vec<String> {
            items.iter().map(|s| (*s).to_string()).collect()
        };

        assert_eq!(parse_fights_flag(&to_args(&[])).unwrap(), None);
        assert_eq!(
            parse_fights_flag(&to_args(&["--fights", "001, 002"])).unwrap(),
            Some(vec!["001".to_string(), "002".to_string()])
        );
        assert_eq!(
            parse_fights_flag(&to_args(&["--fights=001,003"])).unwrap(),
            Some(vec!["001".to_string(), "003".to_string()])
        );
        assert_eq!(
            parse_fights_flag(&to_args(&["--fights= battles/002 , , battles/004 "])).unwrap(),
            Some(vec!["battles/002".to_string(), "battles/004".to_string()])
        );

        // Missing value or empty fight list must bail instead of returning None
        assert!(parse_fights_flag(&to_args(&["--fights"])).is_err());
        assert!(parse_fights_flag(&to_args(&["--fights", ""])).is_err());
        assert!(parse_fights_flag(&to_args(&["--fights", " , , "])).is_err());
        assert!(parse_fights_flag(&to_args(&["--fights="])).is_err());
        assert!(parse_fights_flag(&to_args(&["--fights= , "])).is_err());
        assert!(parse_fights_flag(&to_args(&["--fights", "--other"])).is_err());

        // Unknown / misspelled trailing flags or positional args must bail
        assert!(parse_fights_flag(&to_args(&["--fight", "002"])).is_err());
        assert!(parse_fights_flag(&to_args(&["--fight=002"])).is_err());
        assert!(parse_fights_flag(&to_args(&["--unknown"])).is_err());
        assert!(parse_fights_flag(&to_args(&["extra_positional"])).is_err());
        assert!(parse_fights_flag(&to_args(&["--fights=001", "--unknown"])).is_err());
        assert!(parse_fights_flag(&to_args(&["--fights", "001", "extra"])).is_err());
    }
}
