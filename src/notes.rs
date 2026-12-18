//! What a check hands back that is not a finding of its own: notes, gaps and more findings. The
//! lower layers (running a tool, comparing files with their package) write to this; the modules'
//! `Collector` is what they usually hand it, so the lower layers do not need to know the modules.

use crate::finding::Finding;

pub trait Notes {
    /// Something skipped or that could not be read.
    fn note(&mut self, text: String);
    /// Something a check could not look at: the module is then `limited`.
    fn gap(&mut self, text: String);
    /// Findings made outside the module's own code (an external tool's).
    fn add_findings(&mut self, findings: Vec<Finding>);
}
