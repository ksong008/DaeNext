use super::*;

pub fn ensure_state_schema_with_precommit_failure(path: &Path) -> io::Result<()> {
    ensure_state_schema_with_fault(path, StateMigrationFault::BeforeCommit).map(drop)
}
