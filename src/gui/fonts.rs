//! The fonts the window writes with: Debian's own DejaVu fonts, read from the system. egui's
//! built-in fonts are not used, since one of them (Ubuntu-Light) is under a licence Debian counts
//! as non-free. The window, the picture drawn without a screen and the tests all load them here.

use eframe::egui::{FontData, FontDefinitions, FontFamily};
use std::path::Path;
use std::sync::Arc;

/// The text font (package fonts-dejavu-core).
pub const SANS: &str = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf";
/// The fixed-width font (package fonts-dejavu-mono).
pub const MONO: &str = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf";

/// Why the window does not start when the system has no font at all.
pub const NO_FONT: &str = "the window has no font to write with. Install Debian's fonts with  \
     sudo apt install fonts-dejavu-core fonts-dejavu-mono  and open it again. A scan works without \
     the window too:  scanner --cli";

/// The kind of font asked of the system when a DejaVu file is missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Text,
    FixedWidth,
}

/// A font file's content and its face index, with the name it goes by.
pub struct Font {
    pub name: String,
    pub data: Vec<u8>,
    pub index: u32,
}

/// The fonts of the window, from the DejaVu files of the system; a missing file is replaced by
/// another font of the system, and the fixed-width font falls back to the text font. `Err` with
/// [`NO_FONT`] when there is no font at all.
pub fn definitions() -> Result<FontDefinitions, String> {
    definitions_from(Path::new(SANS), Path::new(MONO), &system_font)
}

/// [`definitions`] with the files and the search of the system given, for the tests.
pub fn definitions_from(
    sans: &Path,
    mono: &Path,
    system: &dyn Fn(Kind) -> Option<Font>,
) -> Result<FontDefinitions, String> {
    let text = file_font(sans).or_else(|| system(Kind::Text));
    let fixed = file_font(mono).or_else(|| system(Kind::FixedWidth));
    let mut defs = FontDefinitions::empty();
    let mut add = |font: Font| {
        let name = font.name.clone();
        defs.font_data.insert(name.clone(), Arc::new(FontData::from_blob(Arc::new(font.data), font.index)));
        name
    };
    let (text, fixed) = match (text, fixed) {
        (None, None) => return Err(NO_FONT.to_string()),
        (Some(t), None) => (add(t), None),
        (None, Some(f)) => {
            let f = add(f);
            (f.clone(), Some(f))
        }
        (Some(t), Some(f)) => (add(t), Some(add(f))),
    };
    defs.families.insert(FontFamily::Proportional, vec![text.clone()]);
    // a character the fixed-width font lacks is looked for in the text font
    defs.families.insert(FontFamily::Monospace, fixed.into_iter().chain([text]).collect());
    Ok(defs)
}

/// A font file that is there and is a font; `None` otherwise.
fn file_font(path: &Path) -> Option<Font> {
    let name = path.file_stem()?.to_string_lossy().into_owned();
    let data = std::fs::read(path).ok()?;
    is_font(&data, 0).then_some(Font { name, data, index: 0 })
}

/// Can the bytes be read as a font (face `index`)?
fn is_font(data: &[u8], index: u32) -> bool {
    skrifa::FontRef::from_index(data, index).is_ok()
}

/// The first font the system offers for this kind (fontconfig), when the DejaVu file is missing.
fn system_font(kind: Kind) -> Option<Font> {
    use fontique::{Collection, CollectionOptions, GenericFamily};
    let mut fonts = Collection::new(CollectionOptions { shared: false, system_fonts: true });
    let generic = match kind {
        Kind::Text => GenericFamily::SansSerif,
        Kind::FixedWidth => GenericFamily::Monospace,
    };
    let families: Vec<_> = fonts.generic_families(generic).collect();
    families.into_iter().find_map(|id| {
        let family = fonts.family(id)?;
        let font = family.default_font()?;
        let data = font.load(None)?.as_ref().to_vec();
        is_font(&data, font.index()).then(|| Font {
            name: format!("system:{}", family.name()),
            data,
            index: font.index(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dejavu() -> Vec<u8> {
        std::fs::read(SANS).expect("DejaVu Sans (fonts-dejavu-core) is installed where the tests run")
    }

    fn names(defs: &FontDefinitions, family: FontFamily) -> Vec<String> {
        defs.families[&family].clone()
    }

    #[test]
    fn the_window_writes_with_debians_dejavu_fonts() {
        let defs = definitions().expect("fonts");
        assert_eq!(names(&defs, FontFamily::Proportional), ["DejaVuSans"]);
        assert_eq!(names(&defs, FontFamily::Monospace), ["DejaVuSansMono", "DejaVuSans"]);
    }

    #[test]
    fn every_character_beyond_ascii_that_the_window_writes_is_in_dejavu_sans() {
        use skrifa::MetadataProvider;
        let data = dejavu();
        let font = skrifa::FontRef::new(&data).expect("a font");
        let charmap = font.charmap();
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut missing = Vec::new();
        let mut files: Vec<_> = std::fs::read_dir(folder.join("gui"))
            .expect("src/gui")
            .map(|e| e.expect("entry").path())
            .chain([folder.join("offscreen.rs")])
            .collect();
        files.sort();
        for file in files {
            let source = std::fs::read_to_string(&file).expect("read");
            for (n, line) in source.lines().enumerate() {
                // comments are not written in the window
                let code = line.trim_start();
                if code.starts_with("//") {
                    continue;
                }
                let code = code.split(" // ").next().unwrap_or(code);
                for c in code.chars().filter(|c| !c.is_ascii()) {
                    if charmap.map(c).is_none() {
                        missing.push(format!("{}:{}: {c:?} (U+{:04X})", file.display(), n + 1, c as u32));
                    }
                }
            }
        }
        assert!(missing.is_empty(), "not in DejaVu Sans:\n{}", missing.join("\n"));
    }

    #[test]
    fn a_missing_file_is_replaced_by_a_font_of_the_system_and_without_any_font_the_window_says_what_to_do() {
        let gone = Path::new("/nonexistent/DejaVuSans.ttf");
        let not_a_font = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let asked = std::cell::RefCell::new(Vec::new());
        let system = |kind: Kind| {
            asked.borrow_mut().push(kind);
            Some(Font { name: format!("system:{kind:?}"), data: dejavu(), index: 0 })
        };
        // both files missing (or no font): both come from the system
        let defs = definitions_from(gone, &not_a_font, &system).expect("fonts");
        assert_eq!(names(&defs, FontFamily::Proportional), ["system:Text"]);
        assert_eq!(names(&defs, FontFamily::Monospace), ["system:FixedWidth", "system:Text"]);
        assert_eq!(*asked.borrow(), [Kind::Text, Kind::FixedWidth]);
        // only the fixed-width font missing, and the system has none: the text font writes it
        let defs = definitions_from(Path::new(SANS), gone, &|_| None).expect("fonts");
        assert_eq!(names(&defs, FontFamily::Monospace), ["DejaVuSans"]);
        // the real search of the system finds a font where the tests run (fontconfig)
        assert!(system_font(Kind::Text).is_some_and(|f| is_font(&f.data, f.index)));
        // no font at all: the window does not start, and says what to install and that --cli works
        let Err(why) = definitions_from(gone, gone, &|_| None) else { panic!("fonts out of nothing") };
        assert!(why.contains("sudo apt install fonts-dejavu-core fonts-dejavu-mono"), "{why}");
        assert!(why.contains("scanner --cli"), "{why}");
    }
}
