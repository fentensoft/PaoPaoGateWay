// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

use crate::dnsutil;
use std::collections::HashSet;
use std::net::IpAddr;
use yaml_rust2::yaml::Hash;
use yaml_rust2::{Yaml, YamlEmitter, YamlLoader};

#[derive(Debug, thiserror::Error)]
pub enum YamlTxErr {
    #[error("read {0}: {1}")]
    Read(String, String),
    #[error("parse {0}: {1}")]
    Parse(String, String),
    #[error("{0}: not a yaml map")]
    NotMap(String),
    #[error("No 'proxies' found in the YAML file")]
    NoProxies,
    #[error("emit: {0}")]
    Emit(String),
}

pub fn combine(files: &[String]) -> Result<String, YamlTxErr> {
    combine_keep(files, false)
}

/// Merge the files with the plain top-level last-wins rule, treating the last
/// file as the gateway base yaml. Allowlisted dns fields found in the earlier
/// (user) files are re-applied afterwards — fake-ip-filter always, nameserver
/// only when keep_nameserver is set — and the sniffer section is forced off
/// since sniffing runs in sb-sniff outside clash.
pub fn combine_keep(files: &[String], keep_nameserver: bool) -> Result<String, YamlTxErr> {
    let mut result = Hash::new();
    let user_files = files.len().saturating_sub(1);
    let mut fake_ip_filter: Option<Yaml> = None;
    let mut nameserver: Option<Yaml> = None;
    for (i, f) in files.iter().enumerate() {
        let doc = load(&read(f)?, f)?;
        let map = doc.as_hash().ok_or_else(|| YamlTxErr::NotMap(f.clone()))?;
        if i < user_files
            && let Some(Yaml::Hash(dns)) = map.get(&Yaml::String("dns".to_string()))
        {
            if fake_ip_filter.is_none() {
                fake_ip_filter = dns
                    .get(&Yaml::String("fake-ip-filter".to_string()))
                    .cloned();
            }
            if nameserver.is_none() {
                nameserver = dns.get(&Yaml::String("nameserver".to_string())).cloned();
            }
        }
        for (k, v) in map {
            result.insert(k.clone(), v.clone());
        }
    }
    if let Some(Yaml::Hash(dns)) = result.get_mut(&Yaml::String("dns".to_string())) {
        if let Some(v) = fake_ip_filter {
            dns.insert(Yaml::String("fake-ip-filter".to_string()), v);
        }
        if keep_nameserver && let Some(v) = nameserver {
            dns.insert(Yaml::String("nameserver".to_string()), v);
        }
    }
    if let Some(Yaml::Hash(sniffer)) = result.get_mut(&Yaml::String("sniffer".to_string())) {
        sniffer.insert(Yaml::String("enable".to_string()), Yaml::Boolean(false));
    }
    emit(&Yaml::Hash(result))
}

pub fn dns_burn(
    input_file: &str,
    dnslist: &str,
    ipv6_enabled: bool,
) -> Result<(String, usize), YamlTxErr> {
    let doc = load(&read(input_file)?, input_file)?;
    let mut config = doc
        .as_hash()
        .ok_or_else(|| YamlTxErr::NotMap(input_file.to_string()))?
        .clone();
    let proxies = doc["proxies"].as_vec().ok_or(YamlTxErr::NoProxies)?.clone();

    let dns_servers: Vec<String> = dnslist
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut domains: Vec<String> = Vec::new();
    let mut domain_seen: HashSet<String> = HashSet::new();
    for p in &proxies {
        if let Some(server) = p["server"].as_str()
            && server.parse::<IpAddr>().is_err()
            && domain_seen.insert(server.to_string())
        {
            domains.push(server.to_string());
        }
    }

    let ex_resolved = dnsutil::resolve_domains_concurrent(&domains, &dns_servers, ipv6_enabled);

    let sub_specs = crate::dohdot::extract_dns_servers(&doc["dns"]);
    let sub_resolved = if !sub_specs.is_empty() {
        let got = resolve_subdns_batch(&domains, &sub_specs, ipv6_enabled);
        crate::ppsub::proxies::subtract_known(got, &ex_resolved, "subdns")
    } else {
        std::collections::HashMap::new()
    };

    let mut used: HashSet<String> = proxies
        .iter()
        .filter_map(|p| p["name"].as_str().map(String::from))
        .collect();

    let mut ex_nodes: Vec<Yaml> = Vec::new();
    let mut subdns_nodes: Vec<Yaml> = Vec::new();

    for p in &proxies {
        let Some(server) = p["server"].as_str() else {
            continue;
        };
        if server.parse::<IpAddr>().is_ok() {
            continue;
        }
        let Some(ph) = p.as_hash() else {
            continue;
        };
        let base = p["name"].as_str().unwrap_or("").to_string();

        for ip in ex_resolved.get(server).cloned().unwrap_or_default() {
            let ipstr = ip.to_string();
            let uniq = generate_node_name(&base, &ipstr, &used);
            used.insert(uniq.clone());
            let mut np = ph.clone();
            np.insert(Yaml::String("name".to_string()), Yaml::String(uniq));
            np.insert(Yaml::String("server".to_string()), Yaml::String(ipstr));
            ex_nodes.push(Yaml::Hash(np));
        }

        for ip in sub_resolved.get(server).cloned().unwrap_or_default() {
            let ipstr = ip.to_string();
            let uniq = generate_subdns_node_name(&base, &ipstr, &used);
            used.insert(uniq.clone());
            let mut np = ph.clone();
            np.insert(Yaml::String("name".to_string()), Yaml::String(uniq));
            np.insert(Yaml::String("server".to_string()), Yaml::String(ipstr));
            subdns_nodes.push(Yaml::Hash(np));
        }
    }

    let added = ex_nodes.len() + subdns_nodes.len();
    let mut all = subdns_nodes;
    all.extend(proxies);
    all.extend(ex_nodes);
    config.insert(Yaml::String("proxies".to_string()), Yaml::Array(all));
    Ok((emit(&Yaml::Hash(config))?, added))
}

fn resolve_subdns_batch(
    domains: &[String],
    specs: &[String],
    ipv6_enabled: bool,
) -> std::collections::HashMap<String, Vec<IpAddr>> {
    crate::resolvepool::resolve_batch(
        crate::resolvepool::DNS_LOG,
        "subdns",
        domains,
        crate::resolvepool::Budget::subdns(),
        |domain, dl| crate::dohdot::resolve_via_servers_traced(domain, specs, ipv6_enabled, dl),
    )
}

pub(crate) fn generate_node_name(base: &str, ip: &str, used: &HashSet<String>) -> String {
    generate_node_name_with_prefix(base, ip, used, "")
}

fn generate_subdns_node_name(base: &str, ip: &str, used: &HashSet<String>) -> String {
    generate_node_name_with_prefix(base, ip, used, "subdns")
}

pub(crate) fn generate_node_name_with_prefix(
    base: &str,
    ip: &str,
    used: &HashSet<String>,
    prefix: &str,
) -> String {
    let suffix = if ip.contains(':') {
        let clean: String = ip.chars().filter(|c| *c != ':').collect();
        if clean.len() > 4 {
            clean[clean.len() - 4..].to_string()
        } else {
            clean
        }
    } else {
        ip.rsplit('.').next().unwrap_or(ip).to_string()
    };
    let candidate = if prefix.is_empty() {
        format!("{base}@{suffix}")
    } else {
        format!("{base}@{prefix}{suffix}")
    };
    if !used.contains(&candidate) {
        return candidate;
    }
    let mut counter = 0i64;
    loop {
        let cand = format!("{candidate}{}", generate_suffix(counter));
        if !used.contains(&cand) {
            return cand;
        }
        counter += 1;
    }
}

pub(crate) fn generate_suffix(mut n: i64) -> String {
    let mut s = String::new();
    loop {
        let rem = (n % 26) as u8;
        s.insert(0, (b'A' + rem) as char);
        n = n / 26 - 1;
        if n < 0 {
            break;
        }
    }
    s
}

fn read(file: &str) -> Result<String, YamlTxErr> {
    std::fs::read_to_string(file).map_err(|e| YamlTxErr::Read(file.to_string(), e.to_string()))
}

fn load(content: &str, file: &str) -> Result<Yaml, YamlTxErr> {
    let mut docs = YamlLoader::load_from_str(content)
        .map_err(|e| YamlTxErr::Parse(file.to_string(), e.to_string()))?;
    if docs.is_empty() {
        return Err(YamlTxErr::Parse(
            file.to_string(),
            "empty document".to_string(),
        ));
    }
    Ok(docs.remove(0))
}

fn emit(y: &Yaml) -> Result<String, YamlTxErr> {
    let mut buf = String::new();
    YamlEmitter::new(&mut buf)
        .dump(y)
        .map_err(|e| YamlTxErr::Emit(format!("{e:?}")))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_is_bijective_base26() {
        assert_eq!(generate_suffix(0), "A");
        assert_eq!(generate_suffix(25), "Z");
        assert_eq!(generate_suffix(26), "AA");
        assert_eq!(generate_suffix(27), "AB");
        assert_eq!(generate_suffix(51), "AZ");
        assert_eq!(generate_suffix(52), "BA");
    }

    #[test]
    fn node_name_octet_and_collision() {
        let mut used = HashSet::new();
        let n1 = generate_node_name("Tokyo", "1.2.3.4", &used);
        assert_eq!(n1, "Tokyo@4");
        used.insert(n1);

        let n2 = generate_node_name("Tokyo", "9.9.9.4", &used);
        assert_eq!(n2, "Tokyo@4A");
        used.insert(n2);
        let n3 = generate_node_name("Tokyo", "8.8.8.4", &used);
        assert_eq!(n3, "Tokyo@4B");
    }

    #[test]
    fn node_name_ipv6_last4_hex() {
        let used = HashSet::new();
        let n = generate_node_name("HK", "2001:db8::beef", &used);
        assert_eq!(n, "HK@beef");
    }

    #[test]
    fn combine_merges_top_level_last_wins() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.yaml");
        let b = dir.path().join("b.yaml");
        std::fs::write(&a, "proxies:\n  - {name: x}\nmode: rule\n").unwrap();
        std::fs::write(&b, "mode: global\ntproxy-port: 1081\n").unwrap();
        let out = combine(&[
            a.to_str().unwrap().to_string(),
            b.to_str().unwrap().to_string(),
        ])
        .unwrap();
        let doc = &YamlLoader::load_from_str(&out).unwrap()[0];
        assert_eq!(
            doc["mode"].as_str(),
            Some("global"),
            "latter overrides mode"
        );
        assert_eq!(doc["tproxy-port"].as_i64(), Some(1081), "keep keys from b");
        assert!(doc["proxies"].as_vec().is_some(), "keep proxies from a");
    }

    #[test]
    fn combine_keep_treats_last_file_as_base() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user.yaml");
        let base = dir.path().join("base.yaml");
        std::fs::write(
            &user,
            "dns:\n  nameserver:\n    - 1.2.3.4\n  fake-ip-filter:\n    - '*.lan'\nsniffer:\n  enable: true\n  sniff:\n    QUIC: true\nproxies:\n  - {name: x}\n",
        )
        .unwrap();
        std::fs::write(
            &base,
            "dns:\n  nameserver:\n    - 223.5.5.5:53#eth0\nsniffer:\n  enable: false\nmode: rule\n",
        )
        .unwrap();
        let files = |dir: &std::path::Path| {
            vec![
                dir.join("user.yaml").to_str().unwrap().to_string(),
                dir.join("base.yaml").to_str().unwrap().to_string(),
            ]
        };

        let out = combine_keep(&files(dir.path()), true).unwrap();
        let doc = &YamlLoader::load_from_str(&out).unwrap()[0];
        assert_eq!(
            doc["dns"]["nameserver"][0].as_str(),
            Some("1.2.3.4"),
            "user nameserver wins with keep_nameserver"
        );
        assert_eq!(
            doc["dns"]["fake-ip-filter"][0].as_str(),
            Some("*.lan"),
            "user fake-ip-filter always wins"
        );
        assert_eq!(
            doc["sniffer"]["enable"],
            Yaml::Boolean(false),
            "sniffer forced off"
        );
        assert_eq!(
            doc["mode"].as_str(),
            Some("rule"),
            "base still wins non-allowlisted keys"
        );

        let out = combine_keep(&files(dir.path()), false).unwrap();
        let doc = &YamlLoader::load_from_str(&out).unwrap()[0];
        assert_eq!(
            doc["dns"]["nameserver"][0].as_str(),
            Some("223.5.5.5:53#eth0"),
            "base nameserver wins without keep_nameserver"
        );
        assert_eq!(
            doc["dns"]["fake-ip-filter"][0].as_str(),
            Some("*.lan"),
            "fake-ip-filter preserved regardless"
        );
    }

    #[test]
    fn combine_keep_forces_sniffer_off_from_user_file() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user.yaml");
        let base = dir.path().join("base.yaml");
        std::fs::write(
            &user,
            "sniffer:\n  enable: true\n  sniff:\n    QUIC: true\n",
        )
        .unwrap();
        std::fs::write(&base, "mode: rule\n").unwrap();
        let out = combine_keep(
            &[
                user.to_str().unwrap().to_string(),
                base.to_str().unwrap().to_string(),
            ],
            false,
        )
        .unwrap();
        let doc = &YamlLoader::load_from_str(&out).unwrap()[0];
        assert_eq!(doc["sniffer"]["enable"], Yaml::Boolean(false));
        assert_eq!(
            doc["sniffer"]["sniff"]["QUIC"].as_bool(),
            Some(true),
            "force-off only flips enable, keeps the rest"
        );
    }

    #[test]
    fn combine_keep_single_file_merges_plain() {
        let dir = tempfile::tempdir().unwrap();
        let only = dir.path().join("only.yaml");
        std::fs::write(&only, "dns:\n  nameserver:\n    - 9.9.9.9\n").unwrap();
        let out = combine_keep(&[only.to_str().unwrap().to_string()], true).unwrap();
        let doc = &YamlLoader::load_from_str(&out).unwrap()[0];
        assert_eq!(
            doc["dns"]["nameserver"][0].as_str(),
            Some("9.9.9.9"),
            "single file has no user files, nothing re-applied"
        );
    }
}
