pub mod kdl;

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use kdl::KdlDocument;
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

pub const DEFAULT_REGISTRY_URL: &str = "https://mpm.trueswaga.top";
pub const MANIFEST_FILENAME: &str = "synvra.kdl";

#[derive(Debug, Clone, PartialEq)]
pub struct PackageMeta {
    pub name: String,
    pub version: String,
    pub authors: Vec<String>,
    pub description: Option<String>,
    pub license: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DependencySource {
    Registry { version: String },
    Git {
        url: String,
        branch: Option<String>,
        tag: Option<String>,
        rev: Option<String>,
    },
    Path {
        path: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Dependency {
    pub name: String,
    pub source: DependencySource,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SynvraManifest {
    pub package: Option<PackageMeta>,
    pub dependencies: Vec<Dependency>,
}

impl SynvraManifest {
    #[allow(dead_code)]
    pub fn is_library(&self) -> bool {
        self.package.is_some()
    }

    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let content = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("Failed to read {}: {}", path.as_ref().display(), e))?;
        Self::from_str(&content)
    }

    pub fn from_str(input: &str) -> Result<Self, String> {
        let doc = KdlDocument::parse(input)?;

        let package = if let Some(pkg_node) = doc.find_node("package") {
            let name = pkg_node
                .find_child("name")
                .and_then(|n| n.get_arg_str(0))
                .or_else(|| pkg_node.get_prop_str("name"))
                .ok_or_else(|| "package block requires a 'name'".to_string())?
                .to_string();

            let version = pkg_node
                .find_child("version")
                .and_then(|n| n.get_arg_str(0))
                .or_else(|| pkg_node.get_prop_str("version"))
                .unwrap_or("0.1.0")
                .to_string();

            let authors: Vec<String> = pkg_node
                .find_children("authors")
                .flat_map(|n| &n.args)
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();

            let description = pkg_node
                .find_child("description")
                .and_then(|n| n.get_arg_str(0))
                .map(str::to_string);

            let license = pkg_node
                .find_child("license")
                .and_then(|n| n.get_arg_str(0))
                .map(str::to_string);

            Some(PackageMeta {
                name,
                version,
                authors,
                description,
                license,
            })
        } else {
            None
        };

        let mut dependencies = Vec::new();
        if let Some(deps_node) = doc.find_node("dependencies") {
            for child in &deps_node.children {
                let name = child.name.clone();
                let source = if let Some(path_str) = child.get_prop_str("path") {
                    DependencySource::Path {
                        path: PathBuf::from(path_str),
                    }
                } else if let Some(git_url) = child.get_prop_str("git") {
                    DependencySource::Git {
                        url: git_url.to_string(),
                        branch: child.get_prop_str("branch").map(str::to_string),
                        tag: child.get_prop_str("tag").map(str::to_string),
                        rev: child.get_prop_str("rev").map(str::to_string),
                    }
                } else if let Some(ver) = child.get_arg_str(0).or_else(|| child.get_prop_str("version")) {
                    DependencySource::Registry {
                        version: ver.to_string(),
                    }
                } else {
                    return Err(format!(
                        "Invalid dependency entry for '{}'. Specify version, git, or path.",
                        name
                    ));
                };

                dependencies.push(Dependency { name, source });
            }
        }

        Ok(SynvraManifest {
            package,
            dependencies,
        })
    }

    pub fn to_kdl_string(&self) -> String {
        let mut out = String::new();

        if let Some(pkg) = &self.package {
            out.push_str("package {\n");
            out.push_str(&format!("    name \"{}\"\n", pkg.name));
            out.push_str(&format!("    version \"{}\"\n", pkg.version));
            if !pkg.authors.is_empty() {
                out.push_str(&format!(
                    "    authors {}\n",
                    pkg.authors
                        .iter()
                        .map(|a| format!("\"{}\"", a))
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
            }
            if let Some(desc) = &pkg.description {
                out.push_str(&format!("    description \"{}\"\n", desc));
            }
            if let Some(lic) = &pkg.license {
                out.push_str(&format!("    license \"{}\"\n", lic));
            }
            out.push_str("}\n\n");
        }

        out.push_str("dependencies {\n");
        for dep in &self.dependencies {
            match &dep.source {
                DependencySource::Registry { version } => {
                    out.push_str(&format!("    {} \"{}\"\n", dep.name, version));
                }
                DependencySource::Git { url, branch, tag, rev } => {
                    out.push_str(&format!("    {} git=\"{}\"", dep.name, url));
                    if let Some(b) = branch {
                        out.push_str(&format!(" branch=\"{}\"", b));
                    }
                    if let Some(t) = tag {
                        out.push_str(&format!(" tag=\"{}\"", t));
                    }
                    if let Some(r) = rev {
                        out.push_str(&format!(" rev=\"{}\"", r));
                    }
                    out.push('\n');
                }
                DependencySource::Path { path } => {
                    out.push_str(&format!("    {} path=\"{}\"\n", dep.name, path.display()));
                }
            }
        }
        out.push_str("}\n");
        out
    }
}

pub struct GlobalCache {
    root_dir: PathBuf,
}

impl GlobalCache {
    pub fn default_dir() -> PathBuf {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            PathBuf::from(local_app_data).join("Synvra").join("pkg")
        } else if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            PathBuf::from(home).join(".syn").join("pkg")
        } else {
            PathBuf::from(".syn_pkg")
        }
    }

    pub fn new() -> Self {
        Self {
            root_dir: Self::default_dir(),
        }
    }

    #[allow(dead_code)]
    pub fn with_root(root: PathBuf) -> Self {
        Self { root_dir: root }
    }

    pub fn git_dir(&self, url: &str) -> PathBuf {
        let hash = simple_hash(url);
        self.root_dir.join("git").join(hash)
    }

    pub fn registry_src_dir(&self, registry: &str, name: &str, version: &str) -> PathBuf {
        let reg_host = registry
            .strip_prefix("https://")
            .or_else(|| registry.strip_prefix("http://"))
            .unwrap_or(registry);
        self.root_dir
            .join("registry")
            .join(reg_host)
            .join("src")
            .join(format!("{}-{}", name, version))
    }

    pub fn resolve_dependencies(
        &self,
        manifest_path: &Path,
        manifest: &SynvraManifest,
    ) -> Result<Vec<(String, PathBuf)>, String> {
        let base_dir = manifest_path.parent().unwrap_or(Path::new("."));
        let mut resolved_files = Vec::new();

        for dep in &manifest.dependencies {
            match &dep.source {
                DependencySource::Path { path } => {
                    let dep_root = if path.is_absolute() {
                        path.clone()
                    } else {
                        base_dir.join(path)
                    };
                    if !dep_root.exists() {
                        return Err(format!(
                            "Local path dependency '{}' not found at {}",
                            dep.name,
                            dep_root.display()
                        ));
                    }
                    collect_synvra_sources(&dep_root, &dep.name, &mut resolved_files)?;
                }
                DependencySource::Git { url, branch, tag, rev } => {
                    let git_repo_dir = self.git_dir(url);
                    if !git_repo_dir.exists() {
                        fs::create_dir_all(&git_repo_dir)
                            .map_err(|e| format!("Failed to create git cache dir: {}", e))?;
                        let status = std::process::Command::new("git")
                            .args(&["clone", url, git_repo_dir.to_str().unwrap()])
                            .status()
                            .map_err(|e| format!("Failed to run git clone: {}", e))?;
                        if !status.success() {
                            return Err(format!("git clone failed for {}", url));
                        }
                    }

                    // Checkout target ref
                    let checkout_ref = rev
                        .as_deref()
                        .or(tag.as_deref())
                        .or(branch.as_deref())
                        .unwrap_or("HEAD");

                    let status = std::process::Command::new("git")
                        .current_dir(&git_repo_dir)
                        .args(&["checkout", checkout_ref])
                        .status()
                        .map_err(|e| format!("Failed to checkout git ref: {}", e))?;
                    if !status.success() {
                        return Err(format!("git checkout {} failed for {}", checkout_ref, url));
                    }

                    collect_synvra_sources(&git_repo_dir, &dep.name, &mut resolved_files)?;
                }
                DependencySource::Registry { version } => {
                    let pkg_dir = self.registry_src_dir(DEFAULT_REGISTRY_URL, &dep.name, version);
                    if !pkg_dir.exists() {
                        let _ = fetch_registry_package(DEFAULT_REGISTRY_URL, &dep.name, version, &pkg_dir);
                    }
                    if pkg_dir.exists() {
                        collect_synvra_sources(&pkg_dir, &dep.name, &mut resolved_files)?;
                    }
                }
            }
        }

        Ok(resolved_files)
    }
}

pub fn pack_package(project_dir: &Path, out_file: &Path) -> Result<(), String> {
    let file = File::create(out_file)
        .map_err(|e| format!("Failed to create archive {}: {}", out_file.display(), e))?;
    let mut zip = ZipWriter::new(file);
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    // 1. Add synvra.kdl if present
    let manifest_path = project_dir.join(MANIFEST_FILENAME);
    if manifest_path.exists() {
        let content = fs::read(&manifest_path)
            .map_err(|e| format!("Failed to read {}: {}", manifest_path.display(), e))?;
        zip.start_file(MANIFEST_FILENAME, options)
            .map_err(|e| e.to_string())?;
        zip.write_all(&content).map_err(|e| e.to_string())?;
    }

    // 2. Add all source files
    let src_dir = project_dir.join("src");
    let target_dir = if src_dir.is_dir() { src_dir } else { project_dir.to_path_buf() };
    add_dir_to_zip(&mut zip, &target_dir, &target_dir, options)?;

    zip.finish().map_err(|e| format!("Failed to finish zip archive: {}", e))?;
    Ok(())
}

fn add_dir_to_zip(
    zip: &mut ZipWriter<File>,
    dir: &Path,
    base: &Path,
    options: SimpleFileOptions,
) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let name = path.strip_prefix(base).map_err(|e| e.to_string())?;
        let name_str = name
            .to_str()
            .ok_or_else(|| "Invalid UTF-8 in filename".to_string())?
            .replace('\\', "/");

        if path.is_dir() {
            if !name_str.is_empty() {
                let dir_entry = format!("{}/", name_str);
                zip.add_directory(&dir_entry, options).map_err(|e| e.to_string())?;
            }
            add_dir_to_zip(zip, &path, base, options)?;
        } else if matches!(path.extension().and_then(|s| s.to_str()), Some("synvra" | "syn"))
            || name_str == MANIFEST_FILENAME
        {
            zip.start_file(&name_str, options).map_err(|e| e.to_string())?;
            let content = fs::read(&path).map_err(|e| e.to_string())?;
            zip.write_all(&content).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn unpack_package(archive_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let file = File::open(archive_path)
        .map_err(|e| format!("Failed to open archive {}: {}", archive_path.display(), e))?;
    let mut zip = ZipArchive::new(file)
        .map_err(|e| format!("Failed to parse archive {}: {}", archive_path.display(), e))?;

    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("Failed to create dest dir {}: {}", dest_dir.display(), e))?;

    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).map_err(|e| e.to_string())?;
        let entry_path = match entry.enclosed_name() {
            Some(p) => p.to_owned(),
            None => continue,
        };
        let outpath = dest_dir.join(entry_path);
        if entry.is_dir() {
            fs::create_dir_all(&outpath).map_err(|e| e.to_string())?;
        } else {
            if let Some(p) = outpath.parent() {
                if !p.exists() {
                    fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
            }
            let mut outfile = File::create(&outpath).map_err(|e| e.to_string())?;
            std::io::copy(&mut entry, &mut outfile).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn fetch_registry_package(
    registry_url: &str,
    name: &str,
    version: &str,
    dest_dir: &Path,
) -> Result<(), String> {
    if dest_dir.exists() && dest_dir.join(MANIFEST_FILENAME).exists() {
        return Ok(());
    }

    let download_url = format!(
        "{}/api/v1/packages/{}/{}/download",
        registry_url.trim_end_matches('/'),
        name,
        version
    );
    let tmp_archive = dest_dir.with_extension("download.tmp");
    if let Some(parent) = tmp_archive.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let status = std::process::Command::new("curl")
        .args(&["-f", "-sL", "-o", tmp_archive.to_str().unwrap(), &download_url])
        .status()
        .map_err(|e| format!("Failed to invoke curl: {}", e))?;

    if !status.success() {
        let _ = fs::remove_file(&tmp_archive);
        return Err(format!(
            "Failed to download package {}@{} from {}",
            name, version, download_url
        ));
    }

    unpack_package(&tmp_archive, dest_dir)?;
    let _ = fs::remove_file(&tmp_archive);
    Ok(())
}

pub fn publish_package(
    registry_url: &str,
    token: Option<&str>,
    project_dir: &Path,
) -> Result<(), String> {
    let manifest_path = project_dir.join(MANIFEST_FILENAME);
    if !manifest_path.exists() {
        return Err(format!(
            "Manifest {} not found in {}",
            MANIFEST_FILENAME,
            project_dir.display()
        ));
    }
    let manifest = SynvraManifest::from_file(&manifest_path)?;
    let pkg = manifest.package.as_ref().ok_or_else(|| {
        "Cannot publish: 'package' block missing in synvra.kdl. Add 'package { name \"...\" version \"...\" }' to publish as a library.".to_string()
    })?;

    let temp_archive = std::env::temp_dir().join(format!("{}-{}.mpkg", pkg.name, pkg.version));
    pack_package(project_dir, &temp_archive)?;

    let publish_url = format!("{}/api/v1/packages/publish", registry_url.trim_end_matches('/'));
    let mut cmd = std::process::Command::new("curl");
    cmd.args(&[
        "-f",
        "-sS",
        "-X",
        "PUT",
        "--data-binary",
        &format!("@{}", temp_archive.display()),
    ]);
    if let Some(tok) = token {
        cmd.args(&["-H", &format!("Authorization: Bearer {}", tok)]);
    }
    cmd.arg(&publish_url);

    let output = cmd.output().map_err(|e| format!("Failed to invoke curl: {}", e))?;
    let _ = fs::remove_file(&temp_archive);

    if !output.status.success() {
        let err_msg = String::from_utf8_lossy(&output.stderr);
        let out_msg = String::from_utf8_lossy(&output.stdout);
        return Err(format!("Publish failed: {} {}", err_msg, out_msg));
    }

    println!("Successfully published {} v{} to {}", pkg.name, pkg.version, registry_url);
    Ok(())
}

fn collect_synvra_sources(
    dir: &Path,
    pkg_name: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let src_dir = dir.join("src");
    let target_dir = if src_dir.is_dir() { &src_dir } else { dir };

    for entry in fs::read_dir(target_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if matches!(path.extension().and_then(|s| s.to_str()), Some("synvra" | "syn")) {
            let file_stem = path.file_stem().unwrap().to_str().unwrap().to_string();
            let qualified = format!("{}/{}", pkg_name, file_stem);
            out.push((qualified, path));
        }
    }
    Ok(())
}

fn simple_hash(s: &str) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    s.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_manifest_roundtrip_app_no_package() {
        let src = r#"dependencies {
    blur-utils "1.0.0"
    telegram-hooks git="https://github.com/swaga/telegram-hooks" branch="main"
    math-lib path="../math-lib"
}
"#;
        let manifest = SynvraManifest::from_str(src).expect("Parse");
        assert!(!manifest.is_library());
        assert_eq!(manifest.dependencies.len(), 3);
        let kdl_out = manifest.to_kdl_string();
        assert!(!kdl_out.contains("package {"));
        assert!(kdl_out.contains("blur-utils \"1.0.0\""));
    }

    #[test]
    fn test_manifest_roundtrip_lib_with_package() {
        let src = r#"package {
    name "blur-utils"
    version "1.2.3"
    authors "Sterepando" "Contributor"
    description "Fast blur helpers"
    license "Apache-2.0"
}

dependencies {
    vector "0.5.0"
}
"#;
        let manifest = SynvraManifest::from_str(src).expect("Parse");
        assert!(manifest.is_library());
        let pkg = manifest.package.as_ref().unwrap();
        assert_eq!(pkg.name, "blur-utils");
        assert_eq!(pkg.version, "1.2.3");
        assert_eq!(pkg.authors, vec!["Sterepando", "Contributor"]);
        assert_eq!(pkg.license.as_deref(), Some("Apache-2.0"));

        let kdl_out = manifest.to_kdl_string();
        assert!(kdl_out.contains("package {"));
        assert!(kdl_out.contains("name \"blur-utils\""));
    }
}
