use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

/// Glob and path-prefix exclusions shared by the real-time guard and on-demand scans.
pub struct Exclusions {
    globs: GlobSet,
    prefixes: Vec<PathBuf>,
}

impl Exclusions {
    pub fn new(patterns: &[String], always: &[PathBuf]) -> Self {
        let mut builder = GlobSetBuilder::new();
        let mut prefixes: Vec<PathBuf> = always.to_vec();
        for raw in patterns {
            let pattern = raw.trim();
            if pattern.is_empty() {
                continue;
            }
            let has_glob = pattern.contains(['*', '?', '[', '{']);
            if !has_glob {
                prefixes.push(PathBuf::from(pattern));
                continue;
            }
            let normalized = pattern.replace('\\', "/");
            match GlobBuilder::new(&normalized).case_insensitive(cfg!(windows)).literal_separator(true).build() {
                Ok(g) => {
                    builder.add(g);
                    // `**/dir/**` should also match the directory itself, so walks can prune it.
                    if let Some(dir) = normalized.strip_suffix("/**") {
                        if let Ok(g) =
                            GlobBuilder::new(dir).case_insensitive(cfg!(windows)).literal_separator(true).build()
                        {
                            builder.add(g);
                        }
                    }
                }
                Err(e) => tracing::warn!("ignoring invalid exclusion {pattern:?}: {e}"),
            }
        }
        let globs = builder.build().unwrap_or_else(|_| GlobSet::empty());
        Self { globs, prefixes }
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        if self.prefixes.iter().any(|p| path.starts_with(p)) {
            return true;
        }
        if cfg!(windows) {
            let normalized = path.to_string_lossy().replace('\\', "/");
            self.globs.is_match(normalized)
        } else {
            self.globs.is_match(path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn developer_exclusions() {
        let ex = Exclusions::new(
            &["**/target/debug/**".into(), "**/node_modules/**".into(), "/opt/games".into()],
            &[PathBuf::from("/var/lib/sentry-core")],
        );
        assert!(ex.is_excluded(Path::new("/home/u/proj/target/debug/build/foo")));
        assert!(ex.is_excluded(Path::new("/home/u/proj/target/debug")));
        assert!(ex.is_excluded(Path::new("/home/u/web/node_modules/x/index.js")));
        assert!(ex.is_excluded(Path::new("/opt/games/bin/run")));
        assert!(ex.is_excluded(Path::new("/var/lib/sentry-core/quarantine/a")));
        assert!(!ex.is_excluded(Path::new("/home/u/Downloads/setup.bin")));
        assert!(!ex.is_excluded(Path::new("/home/u/proj/target/release-notes.txt")));
    }
}
