//! Data model, stored as JSON in `<data>/data.json`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Number of lesson rows in a schedule (the original UI had 8).
pub const LESSONS: usize = 8;

/// The three kinds of bell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bell {
    /// "Jelző" – warning bell before the lesson.
    Jelzo,
    /// "Becsengetés" – lesson start.
    Becsengetes,
    /// "Kicsengetés" – lesson end.
    Kicsengetes,
}

impl Bell {
    pub const ALL: [Bell; 3] = [Bell::Jelzo, Bell::Becsengetes, Bell::Kicsengetes];

    pub fn index(self) -> usize {
        match self {
            Bell::Jelzo => 0,
            Bell::Becsengetes => 1,
            Bell::Kicsengetes => 2,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Bell::Jelzo => "jelző",
            Bell::Becsengetes => "becsengetés",
            Bell::Kicsengetes => "kicsengetés",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Lesson {
    #[serde(default)]
    pub jelzo: String,
    #[serde(default)]
    pub becsengetes: String,
    #[serde(default)]
    pub kicsengetes: String,
}

impl Lesson {
    pub fn get(&self, bell: Bell) -> &str {
        match bell {
            Bell::Jelzo => &self.jelzo,
            Bell::Becsengetes => &self.becsengetes,
            Bell::Kicsengetes => &self.kicsengetes,
        }
    }
}

/// Which uploaded sound (by id) each bell uses.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SoundRefs {
    #[serde(default)]
    pub jelzo: Option<String>,
    #[serde(default)]
    pub becsengetes: Option<String>,
    #[serde(default)]
    pub kicsengetes: Option<String>,
}

impl SoundRefs {
    pub fn get(&self, bell: Bell) -> Option<&str> {
        match bell {
            Bell::Jelzo => self.jelzo.as_deref(),
            Bell::Becsengetes => self.becsengetes.as_deref(),
            Bell::Kicsengetes => self.kicsengetes.as_deref(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Schedule {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub sounds: SoundRefs,
    #[serde(default)]
    pub lessons: Vec<Lesson>,
}

/// An uploaded sound file. The file on disk is `<data>/sounds/<file>`, where
/// `file` is always server-generated (`<id>.mp3` / `<id>.wav`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sound {
    pub id: String,
    pub name: String,
    pub file: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Data {
    /// Id of the schedule that is in force.
    #[serde(default)]
    pub current: Option<String>,
    #[serde(default)]
    pub schedules: Vec<Schedule>,
    #[serde(default)]
    pub sounds: Vec<Sound>,
}

impl Data {
    pub fn schedule(&self, id: &str) -> Option<&Schedule> {
        self.schedules.iter().find(|s| s.id == id)
    }

    pub fn sound(&self, id: &str) -> Option<&Sound> {
        self.sounds.iter().find(|s| s.id == id)
    }

    pub fn current_schedule(&self) -> Option<&Schedule> {
        self.current.as_deref().and_then(|id| self.schedule(id))
    }

    pub fn title_taken(&self, title: &str, ignore_id: Option<&str>) -> bool {
        self.schedules
            .iter()
            .any(|s| s.title == title && Some(s.id.as_str()) != ignore_id)
    }

    /// `base`, or `base (2)`, `base (3)` … if taken.
    pub fn unique_title(&self, base: &str) -> String {
        if !self.title_taken(base, None) {
            return base.to_string();
        }
        (2..)
            .map(|n| format!("{base} ({n})"))
            .find(|t| !self.title_taken(t, None))
            .expect("infinite iterator")
    }

    /// How many schedules use this sound.
    pub fn sound_uses(&self, sound_id: &str) -> usize {
        self.schedules
            .iter()
            .filter(|s| Bell::ALL.iter().any(|b| s.sounds.get(*b) == Some(sound_id)))
            .count()
    }
}

/// The schedule in force, with sound ids resolved to file paths. This is
/// what the bell thread works from.
#[derive(Debug, Clone, PartialEq)]
pub struct ActiveSchedule {
    pub schedule: Schedule,
    pub paths: [Option<PathBuf>; 3],
}

impl ActiveSchedule {
    pub fn build(data: &Data, sounds_dir: &std::path::Path) -> Option<ActiveSchedule> {
        let schedule = data.current_schedule()?.clone();
        let mut paths: [Option<PathBuf>; 3] = [None, None, None];
        for bell in Bell::ALL {
            paths[bell.index()] = schedule
                .sounds
                .get(bell)
                .and_then(|id| data.sound(id))
                .map(|s| sounds_dir.join(&s.file));
        }
        Some(ActiveSchedule { schedule, paths })
    }

    /// Which bell (if any) rings at `hour:minute`.
    ///
    /// If several bells share a minute, the later one wins (kicsengetes over
    /// becsengetes over jelzo) – same as the original desktop app.
    pub fn bell_at(&self, hour: u32, minute: u32) -> Option<Bell> {
        let target = Some((hour, minute));
        let mut found = None;
        for bell in Bell::ALL {
            if self
                .schedule
                .lessons
                .iter()
                .any(|l| parse_hhmm(l.get(bell)) == target)
            {
                found = Some(bell);
            }
        }
        found
    }
}

/// Parse `H:MM`, `HH:MM`, `H.MM` or `HH.MM`. Minutes must be two digits.
pub fn parse_hhmm(s: &str) -> Option<(u32, u32)> {
    let s = s.trim();
    let (h, m) = s.split_once([':', '.'])?;
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    if !digits(h) || !digits(m) || h.len() > 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some((h, m))
}

/// Normalise user input to `HH:MM`. Empty input stays empty (= no bell).
/// Returns `None` if the text is not a valid time.
pub fn normalize_time(s: &str) -> Option<String> {
    if s.trim().is_empty() {
        return Some(String::new());
    }
    parse_hhmm(s).map(|(h, m)| format!("{h:02}:{m:02}"))
}

/// Random lowercase-hex id with `bytes` bytes of entropy.
pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("system random number generator unavailable");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    fn parses_valid_times() {
        assert_eq!(parse_hhmm("07:45"), Some((7, 45)));
        assert_eq!(parse_hhmm("7:45"), Some((7, 45)));
        assert_eq!(parse_hhmm("7.45"), Some((7, 45)));
        assert_eq!(parse_hhmm(" 23:59 "), Some((23, 59)));
        assert_eq!(parse_hhmm("00:00"), Some((0, 0)));
    }

    #[test]
    fn rejects_invalid_times() {
        for bad in [
            "", "24:00", "12:60", "12:5", "abc", "12", "12:34x", "x12:34", "123:00", "12:345",
            ":30", "1:2:3", "-1:30", "+1:30",
        ] {
            assert_eq!(parse_hhmm(bad), None, "{bad:?} should be rejected");
        }
    }

    #[test]
    fn normalizes() {
        assert_eq!(normalize_time("7.5x"), None);
        assert_eq!(normalize_time("7.05").as_deref(), Some("07:05"));
        assert_eq!(normalize_time("  ").as_deref(), Some(""));
    }

    pub fn sample() -> Schedule {
        Schedule {
            id: "s1".into(),
            title: "T".into(),
            sounds: SoundRefs {
                jelzo: Some("a".into()),
                becsengetes: Some("b".into()),
                kicsengetes: None,
            },
            lessons: vec![
                Lesson {
                    jelzo: "7:45".into(),
                    becsengetes: "07:50".into(),
                    kicsengetes: "08:35".into(),
                },
                Lesson {
                    jelzo: "".into(),
                    becsengetes: "08:45".into(),
                    kicsengetes: "".into(),
                },
            ],
        }
    }

    pub fn active(s: Schedule) -> ActiveSchedule {
        ActiveSchedule {
            schedule: s,
            paths: [Some("/j".into()), Some("/b".into()), None],
        }
    }

    #[test]
    fn finds_bells_including_unpadded_times() {
        let a = active(sample());
        assert_eq!(a.bell_at(7, 45), Some(Bell::Jelzo));
        assert_eq!(a.bell_at(7, 50), Some(Bell::Becsengetes));
        assert_eq!(a.bell_at(8, 35), Some(Bell::Kicsengetes));
        assert_eq!(a.bell_at(8, 45), Some(Bell::Becsengetes));
        assert_eq!(
            a.bell_at(0, 0),
            None,
            "empty fields must never match midnight"
        );
        assert_eq!(a.bell_at(9, 0), None);
    }

    #[test]
    fn later_bell_wins_on_collision() {
        let mut s = sample();
        s.lessons[1].jelzo = "08:35".into();
        assert_eq!(active(s).bell_at(8, 35), Some(Bell::Kicsengetes));
    }

    #[test]
    fn unique_titles_and_sound_uses() {
        let mut d = Data::default();
        d.schedules.push(sample());
        assert_eq!(d.unique_title("Új"), "Új");
        assert_eq!(d.unique_title("T"), "T (2)");
        d.schedules.push(Schedule {
            id: "s2".into(),
            title: "T (2)".into(),
            ..Default::default()
        });
        assert_eq!(d.unique_title("T"), "T (3)");
        assert_eq!(d.sound_uses("a"), 1);
        assert_eq!(d.sound_uses("zzz"), 0);
        assert!(d.title_taken("T", None));
        assert!(
            !d.title_taken("T", Some("s1")),
            "a schedule may keep its own title"
        );
    }

    #[test]
    fn active_build_resolves_paths() {
        let mut d = Data::default();
        d.sounds.push(Sound {
            id: "a".into(),
            name: "A".into(),
            file: "a.mp3".into(),
        });
        d.schedules.push(sample());
        assert!(
            ActiveSchedule::build(&d, std::path::Path::new("/s")).is_none(),
            "no current schedule"
        );
        d.current = Some("s1".into());
        let a = ActiveSchedule::build(&d, std::path::Path::new("/s")).unwrap();
        assert_eq!(
            a.paths[0].as_deref(),
            Some(std::path::Path::new("/s/a.mp3"))
        );
        assert_eq!(a.paths[1], None, "unknown sound id resolves to nothing");
        assert_eq!(a.paths[2], None);
    }

    #[test]
    fn random_ids_differ() {
        assert_ne!(random_hex(16), random_hex(16));
        assert_eq!(random_hex(8).len(), 16);
    }
}
