//! 列表和按名称加载使用同一份有序目录。显式文件路径可消除重名歧义。
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

struct Entry {
    path: PathBuf,
    name: String,
    version: String,
    error: Option<String>,
}

fn discover(paths: &[PathBuf]) -> Result<Vec<Entry>> {
    let mut roots = paths.to_vec();
    if let Some(dir) = std::env::current_exe()?.parent() {
        roots.push(dir.join("protocols"));
    }
    let mut files = BTreeSet::new();
    let mut visited = BTreeSet::new();
    while let Some(dir) = roots.pop() {
        if !dir.try_exists()? || !visited.insert(dir.canonicalize()?) {
            continue;
        }
        for entry in
            std::fs::read_dir(&dir).with_context(|| format!("搜索协议目录 {}", dir.display()))?
        {
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() {
                roots.push(path);
            } else if kind.is_file()
                && path
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("psl"))
            {
                files.insert(path.canonicalize()?);
            }
        }
    }
    let mut entries = Vec::new();
    for path in files {
        let src = std::fs::read_to_string(&path)
            .with_context(|| format!("读取协议 {}", path.display()))?;
        let (name, version, error) = match packet_dsl::parse(&src) {
            Ok(schema) => {
                let error = packet_dsl::validate(&schema).err().map(|e| e.to_string());
                (schema.name.to_string(), schema.version.to_string(), error)
            }
            Err(e) => (String::new(), String::new(), Some(e.to_string())),
        };
        entries.push(Entry {
            path,
            name,
            version,
            error,
        });
    }
    Ok(entries)
}

pub fn locate(protocol: &str, paths: &[PathBuf]) -> Result<PathBuf> {
    let direct = Path::new(protocol);
    if direct.is_file() {
        return Ok(direct.to_owned());
    }
    let entries = discover(paths)?;
    let mut hits: Vec<_> = entries
        .iter()
        .filter(|entry| entry.name.eq_ignore_ascii_case(protocol))
        .collect();
    if hits.is_empty() {
        hits = entries
            .iter()
            .filter(|entry| {
                entry
                    .path
                    .file_stem()
                    .is_some_and(|s| s.eq_ignore_ascii_case(protocol))
            })
            .collect();
    }
    match hits.as_slice() {
        [entry] => Ok(entry.path.clone()),
        [] => bail!("找不到协议 {protocol}，请使用 protocols 列出协议，或指定 .psl 文件路径"),
        _ => bail!(
            "协议 {protocol} 重名，请指定文件路径：{}",
            hits.iter()
                .map(|e| e.path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

pub fn list(paths: &[PathBuf]) -> Result<u8> {
    let entries = discover(paths)?;
    let mut names = BTreeMap::new();
    for entry in &entries {
        *names.entry(entry.name.to_ascii_lowercase()).or_insert(0) += 1;
    }
    let mut invalid = false;
    for entry in &entries {
        let status = if let Some(e) = &entry.error {
            invalid = true;
            e.as_str()
        } else if names[&entry.name.to_ascii_lowercase()] > 1 {
            invalid = true;
            "重名，请指定路径"
        } else {
            "✓"
        };
        println!(
            "{:<16} {:<8} {} {}",
            entry.name,
            entry.version,
            status,
            entry.path.display()
        );
    }
    println!("共 {} 份协议文件", entries.len());
    Ok(if invalid {
        crate::commands::EXIT_PARSE_FAILURES
    } else {
        0
    })
}
