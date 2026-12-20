//! Persistence (`data.json`, atomic writes) and import of the old desktop
//! app's `schedule.xml`.

use crate::model::*;
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub fn data_file(dir: &Path) -> PathBuf {
    dir.join("data.json")
}

pub fn sounds_dir(dir: &Path) -> PathBuf {
    dir.join("sounds")
}

pub fn load(dir: &Path) -> Result<Data, String> {
    match std::fs::read(data_file(dir)) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", data_file(dir).display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Data::default()),
        Err(e) => Err(format!("{}: {e}", data_file(dir).display())),
    }
}

pub fn save(dir: &Path, data: &Data) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(data).map_err(|e| e.to_string())?;
    write_atomic(&data_file(dir), &json)
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

// ---- legacy schedule.xml (desktop app) -------------------------------------

#[derive(Deserialize, Default)]
#[serde(rename = "root")]
struct LegacyRoot {
    #[serde(default)]
    currentschedule: String,
    #[serde(rename = "schedule", default)]
    schedules: Vec<LegacySchedule>,
}

#[derive(Deserialize, Default)]
struct LegacySchedule {
    #[serde(default)]
    title: String,
    #[serde(rename = "lesson", default)]
    lessons: Vec<LegacyLesson>,
}

#[derive(Deserialize, Default)]
struct LegacyLesson {
    #[serde(default)]
    jelzo: String,
    #[serde(default)]
    becsengetes: String,
    #[serde(default)]
    kicsengetes: String,
}

/// Import schedules from the desktop app's XML into `data`. Sound files were
/// Windows paths and cannot be carried over, so imported schedules have no
/// sounds until you pick uploaded ones. Returns the number imported.
pub fn import_legacy_xml(data: &mut Data, xml: &str) -> Result<usize, String> {
    let xml = xml.trim_start_matches('\u{feff}');
    let root: LegacyRoot = quick_xml::de::from_str(xml).map_err(|e| e.to_string())?;
    let mut imported = 0;
    for ls in root.schedules {
        let title = ls.title.trim();
        if title.is_empty() {
            continue;
        }
        let mut lessons: Vec<Lesson> = ls
            .lessons
            .iter()
            .take(LESSONS)
            .map(|l| Lesson {
                jelzo: normalize_time(&l.jelzo).unwrap_or_default(),
                becsengetes: normalize_time(&l.becsengetes).unwrap_or_default(),
                kicsengetes: normalize_time(&l.kicsengetes).unwrap_or_default(),
            })
            .collect();
        lessons.resize(LESSONS, Lesson::default());
        let id = random_hex(8);
        let new_title = data.unique_title(title);
        if title == root.currentschedule.trim() && data.current.is_none() {
            data.current = Some(id.clone());
        }
        data.schedules.push(Schedule {
            id,
            title: new_title,
            sounds: SoundRefs::default(),
            lessons,
        });
        imported += 1;
    }
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "sbweb-{tag}-{}-{}",
            std::process::id(),
            random_hex(4)
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn save_and_load_roundtrip() {
        let d = tmpdir("rt");
        assert_eq!(
            load(&d).unwrap(),
            Data::default(),
            "missing file = empty data"
        );
        let mut data = Data { current: Some("x".into()), ..Default::default() };
        data.sounds.push(Sound {
            id: "x".into(),
            name: "Ő \"quote\" <b>".into(),
            file: "x.mp3".into(),
        });
        save(&d, &data).unwrap();
        assert_eq!(load(&d).unwrap(), data);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn corrupt_json_is_an_error_not_silently_empty() {
        let d = tmpdir("bad");
        std::fs::write(data_file(&d), "{not json").unwrap();
        assert!(load(&d).is_err());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn imports_original_csharp_file() {
        let xml = "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root>\n  <currentschedule>Rovid</currentschedule>\n  <schedule>\n    <title>Normal</title>\n    <sound><jelzo>C:\\a.mp3</jelzo><becsengetes>C:\\b.mp3</becsengetes><kicsengetes>C:\\c.mp3</kicsengetes></sound>\n    <lesson id=\"1\"><jelzo>7:45</jelzo><becsengetes /><kicsengetes>08:35</kicsengetes></lesson>\n  </schedule>\n  <schedule><title>Rovid</title><sound><jelzo>x</jelzo><becsengetes>y</becsengetes><kicsengetes>z</kicsengetes></sound></schedule>\n</root>";
        let mut data = Data::default();
        assert_eq!(import_legacy_xml(&mut data, xml).unwrap(), 2);
        assert_eq!(data.schedules.len(), 2);
        assert_eq!(data.schedules[0].lessons.len(), LESSONS);
        assert_eq!(data.schedules[0].lessons[0].jelzo, "07:45", "normalised");
        assert_eq!(data.schedules[0].lessons[0].becsengetes, "");
        assert_eq!(data.current.as_deref(), Some(data.schedules[1].id.as_str()));
        // importing again must not collide on titles
        import_legacy_xml(&mut data, xml).unwrap();
        let titles: std::collections::HashSet<_> =
            data.schedules.iter().map(|s| s.title.clone()).collect();
        assert_eq!(titles.len(), data.schedules.len());
        assert!(import_legacy_xml(&mut data, "<root><schedule>").is_err());
    }
}
