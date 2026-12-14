//! Diff-only destination selection and preflight; shared writers own file writes.
use super::super::destination::{aliases, destination};
use super::{Error, Format, Output, sbom};

pub(super) fn reports(output: &Output) -> impl Iterator<Item = (Format, &sbom::Output)> {
    let reports = match output {
        Output::Single {
            format,
            destination,
        } => [Some((*format, destination)), None],
        Output::JsonAndMarkdown { json, markdown } => [
            Some((Format::Json, json)),
            Some((Format::Markdown, markdown)),
        ],
    };
    reports.into_iter().flatten()
}

pub(super) fn validate(output: &Output) -> Result<(), Error> {
    let Output::JsonAndMarkdown { json, markdown } = output else {
        return Ok(());
    };
    match (json, markdown) {
        (sbom::Output::Stdout, sbom::Output::Stdout) => Err(Error::DiffOutputConflict),
        (sbom::Output::File(a), sbom::Output::File(b)) => {
            if aliases(a, b)? {
                return Err(Error::DiffOutputConflict);
            }
            Ok(())
        }
        (sbom::Output::File(path), _) | (_, sbom::Output::File(path)) => {
            destination(path).map(|_| ())
        }
    }
}
