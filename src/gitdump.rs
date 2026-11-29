#![allow(dead_code, unused_imports)]

//! Git dumper complet — gix parsing, extraction blobs, secrets

use crate::config::{GIT_MAX_SIZE_BYTES, GIT_MAX_OBJECTS, GIT_MAX_DURATION_S, GIT_BLOB_MAX_SIZE};
use crate::errors::GitError;
use crate::secrets::extract_secrets;
use crate::types::Secret;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tempfile::TempDir;

pub struct GitDumper {
    temp_dir: TempDir,
    start: Instant,
    total_size: u64,
    object_count: usize,
}

#[derive(Debug, Clone)]
pub struct GitBlob {
    pub path: String,
    pub sha: String,
    pub size: u64,
    pub content: String,
}

impl GitDumper {
    pub fn new() -> Result<Self, GitError> {
        Ok(Self {
            temp_dir: tempfile::tempdir().map_err(GitError::Io)?,
            start: Instant::now(),
            total_size: 0,
            object_count: 0,
        })
    }

    pub async fn dump(&mut self, base_url: &str) -> Result<Vec<PathBuf>, GitError> {
        if self.start.elapsed() > Duration::from_secs(GIT_MAX_DURATION_S) {
            return Err(GitError::Timeout);
        }

        let files = vec!["HEAD", "config", "index", "packed-refs"];
        let mut downloaded = Vec::new();
        
        let client = reqwest::Client::new();
        
        for file in files {
            if self.total_size >= GIT_MAX_SIZE_BYTES {
                return Err(GitError::SizeLimitExceeded);
            }
            
            let url = format!("{}/.git/{}", base_url.trim_end_matches('/'), file);
            
            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(bytes) = resp.bytes().await {
                        let size = bytes.len() as u64;
                        if self.total_size + size > GIT_MAX_SIZE_BYTES {
                            return Err(GitError::SizeLimitExceeded);
                        }
                        
                        let path = self.temp_dir.path().join(file);
                        if let Some(parent) = path.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        
                        if std::fs::write(&path, &bytes).is_ok() {
                            self.total_size += size;
                            downloaded.push(path);
                        }
                    }
                }
                _ => continue,
            }
        }
        
        Ok(downloaded)
    }

    pub fn extract_blobs(&mut self, _paths: &[PathBuf]) -> Result<Vec<GitBlob>, GitError> {
        let git_dir = self.temp_dir.path().join(".git");
        if !git_dir.exists() {
            let _ = std::fs::create_dir(&git_dir);
            for path in _paths {
                if let Some(name) = path.file_name() {
                    let dest = git_dir.join(name);
                    let _ = std::fs::copy(path, dest);
                }
            }
        }
        
        let mut blobs = Vec::new();
        
        match gix::open(self.temp_dir.path()) {
            Ok(repo) => {
                if let Ok(mut head) = repo.head() {
                    if let Ok(commit) = head.peel_to_commit_in_place() {
                        if let Ok(tree_id) = commit.tree_id() {
                            if let Ok(tree_obj) = repo.find_object(tree_id) {
                                if let Ok(tree) = tree_obj.try_into_tree() {
                                    if let Ok(decoded) = tree.decode() {
                                        let owned_tree = decoded.to_owned();
                                        self.walk_tree(&repo, &owned_tree, "", &mut blobs)?;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => {
                if let Ok(index_path) = self.temp_dir.path().join(".git/index").canonicalize() {
                    if let Ok(index) = gix::index::File::at(&index_path, gix::hash::Kind::Sha1, false, Default::default()) {
                        for entry in index.entries() {
                            if self.object_count >= GIT_MAX_OBJECTS {
                                return Err(GitError::ObjectCountExceeded);
                            }
                            
                            if let Ok(path_str) = std::str::from_utf8(entry.path(&index)) {
                                blobs.push(GitBlob {
                                    path: path_str.to_string(),
                                    sha: hex::encode(entry.id.as_bytes()),
                                    size: entry.stat.size as u64,
                                    content: String::new(),
                                });
                                self.object_count += 1;
                            }
                        }
                    }
                }
            }
        }
        
        Ok(blobs)
    }
    
    fn walk_tree(&mut self, repo: &gix::Repository, tree: &gix::objs::Tree, prefix: &str, blobs: &mut Vec<GitBlob>) -> Result<(), GitError> {
        if self.object_count >= GIT_MAX_OBJECTS {
            return Err(GitError::ObjectCountExceeded);
        }
        
        if self.start.elapsed() > Duration::from_secs(GIT_MAX_DURATION_S) {
            return Err(GitError::Timeout);
        }
        
        for entry in tree.entries.iter() {
            if self.object_count >= GIT_MAX_OBJECTS {
                break;
            }
            
            let name = std::str::from_utf8(&entry.filename).unwrap_or("");
            let full_path = if prefix.is_empty() {
                name.to_string()
            } else {
                format!("{}/{}", prefix, name)
            };
            
            match entry.mode.kind() {
                gix::objs::tree::EntryKind::Blob | gix::objs::tree::EntryKind::BlobExecutable => {
                    if let Ok(obj) = repo.find_object(entry.oid) {
                        let size = obj.data.len() as u64;
                        
                        if size > GIT_BLOB_MAX_SIZE as u64 {
                            continue;
                        }
                        
                        if is_binary(&obj.data) {
                            continue;
                        }
                        
                        if let Ok(content) = String::from_utf8(obj.data.to_vec()) {
                            blobs.push(GitBlob {
                                path: full_path,
                                sha: entry.oid.to_string(),
                                size,
                                content,
                            });
                            self.object_count += 1;
                            self.total_size += size;
                        }
                    }
                }
                gix::objs::tree::EntryKind::Tree => {
                    if let Ok(obj) = repo.find_object(entry.oid) {
                        if let Ok(subtree) = gix::objs::TreeRef::from_bytes(&obj.data) {
                            self.walk_tree(repo, &subtree.into(), &full_path, blobs)?;
                        }
                    }
                }
                _ => {}
            }
        }
        
        Ok(())
    }

    pub fn path(&self) -> &std::path::Path {
        self.temp_dir.path()
    }
}

impl Default for GitDumper {
    fn default() -> Self {
        Self::new().expect("failed to create tempdir for GitDumper")
    }
}

fn is_binary(data: &[u8]) -> bool {
    if data.len() < 8192 {
        return data.iter().take(data.len()).any(|&b| b == 0);
    }
    data.iter().take(8192).any(|&b| b == 0)
}

pub fn extract_secrets_from_blobs(blobs: &[GitBlob], base_url: &str) -> Vec<Secret> {
    let mut secrets = Vec::new();
    
    for blob in blobs {
        let file_secrets = extract_secrets(&blob.content, base_url, Some(blob.path.clone()));
        secrets.extend(file_secrets);
    }
    
    secrets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gitdumper_creation() {
        let dumper = GitDumper::new().unwrap();
        assert!(dumper.path().exists());
    }
    
    #[test]
    fn test_is_binary() {
        assert!(is_binary(b"\x00binary"));
        assert!(!is_binary(b"text content"));
    }
}
