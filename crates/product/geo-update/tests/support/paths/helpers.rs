use super::*;

impl ProductGeodataPaths {
    pub fn for_directory(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            search: vec![dir.clone()],
            preferred: Some(dir.clone()),
            fallback: dir,
        }
    }

    pub fn for_search_directories(search: Vec<PathBuf>, preferred: Option<PathBuf>) -> Self {
        let fallback = search
            .last()
            .expect("at least one geodata directory")
            .clone();
        Self {
            search,
            preferred,
            fallback,
        }
    }
}
