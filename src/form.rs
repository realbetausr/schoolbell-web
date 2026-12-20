//! The schedule edit form: parsing from POST fields and validation.

use crate::model::*;
use std::collections::HashMap;

/// Raw form contents, kept as typed so an invalid form can be shown again.
#[derive(Debug, Clone, PartialEq)]
pub struct FormValues {
    pub title: String,
    /// Sound ids for jelző, becsengetés, kicsengetés ("" = none chosen).
    pub sounds: [String; 3],
    pub times: Vec<[String; 3]>,
}

impl Default for FormValues {
    fn default() -> Self {
        FormValues {
            title: String::new(),
            sounds: Default::default(),
            times: vec![Default::default(); LESSONS],
        }
    }
}

impl FormValues {
    pub fn from_map(m: &HashMap<String, String>) -> Self {
        let get = |k: &str| m.get(k).cloned().unwrap_or_default();
        let mut f = FormValues {
            title: get("title"),
            ..Default::default()
        };
        for k in 0..3 {
            f.sounds[k] = get(&format!("sound_{k}"));
        }
        for (i, row) in f.times.iter_mut().enumerate() {
            for (k, cell) in row.iter_mut().enumerate() {
                *cell = get(&format!("t{i}_{k}"));
            }
        }
        f
    }

    pub fn from_schedule(s: &Schedule) -> Self {
        let mut f = FormValues {
            title: s.title.clone(),
            ..Default::default()
        };
        for bell in Bell::ALL {
            f.sounds[bell.index()] = s.sounds.get(bell).unwrap_or_default().to_string();
        }
        for (i, l) in s.lessons.iter().take(LESSONS).enumerate() {
            for bell in Bell::ALL {
                f.times[i][bell.index()] = l.get(bell).to_string();
            }
        }
        f
    }

    /// Validate against the existing data. `editing` is the id of the
    /// schedule being edited (it may keep its own title).
    pub fn validate(
        &self,
        data: &Data,
        editing: Option<&str>,
    ) -> Result<(String, SoundRefs, Vec<Lesson>), String> {
        let title = self.title.trim();
        if title.is_empty() {
            return Err("Adja meg a csengetési rend elnevezését.".into());
        }
        if title.chars().count() > 80 {
            return Err("Az elnevezés legfeljebb 80 karakter lehet.".into());
        }
        if data.title_taken(title, editing) {
            return Err(format!("Már van \"{title}\" nevű csengetési rend."));
        }
        let mut ids: [Option<String>; 3] = [None, None, None];
        for bell in Bell::ALL {
            let id = self.sounds[bell.index()].trim();
            if id.is_empty() {
                return Err(format!("Nincs kiválasztva a(z) {} hangfájl.", bell.label()));
            }
            if data.sound(id).is_none() {
                return Err(format!(
                    "A kiválasztott {} hangfájl nem létezik.",
                    bell.label()
                ));
            }
            ids[bell.index()] = Some(id.to_string());
        }
        let mut lessons = Vec::with_capacity(LESSONS);
        let mut any_time = false;
        for (i, row) in self.times.iter().enumerate() {
            let mut lesson = Lesson::default();
            for bell in Bell::ALL {
                let cell = &row[bell.index()];
                let Some(norm) = normalize_time(cell) else {
                    return Err(format!(
                        "Hibás időpont ({}. óra, {}): \"{}\" – a helyes formátum ÓÓ:PP.",
                        i + 1,
                        bell.label(),
                        cell.trim()
                    ));
                };
                any_time |= !norm.is_empty();
                match bell {
                    Bell::Jelzo => lesson.jelzo = norm,
                    Bell::Becsengetes => lesson.becsengetes = norm,
                    Bell::Kicsengetes => lesson.kicsengetes = norm,
                }
            }
            lessons.push(lesson);
        }
        if !any_time {
            return Err("Adjon meg legalább egy időpontot.".into());
        }
        let [jelzo, becsengetes, kicsengetes] = ids;
        Ok((
            title.to_string(),
            SoundRefs {
                jelzo,
                becsengetes,
                kicsengetes,
            },
            lessons,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data() -> Data {
        let mut d = Data::default();
        for id in ["a", "b", "c"] {
            d.sounds.push(Sound {
                id: id.into(),
                name: id.into(),
                file: format!("{id}.wav"),
            });
        }
        d.schedules.push(Schedule {
            id: "s1".into(),
            title: "Normál".into(),
            ..Default::default()
        });
        d
    }

    fn valid() -> FormValues {
        let mut f = FormValues {
            title: " Rövid ".into(),
            sounds: ["a".into(), "b".into(), "c".into()],
            ..Default::default()
        };
        f.times[0] = ["7:45".into(), "07.50".into(), "".into()];
        f
    }

    #[test]
    fn builds_and_normalizes() {
        let (title, sounds, lessons) = valid().validate(&data(), None).unwrap();
        assert_eq!(title, "Rövid");
        assert_eq!(sounds.becsengetes.as_deref(), Some("b"));
        assert_eq!(lessons.len(), LESSONS);
        assert_eq!(lessons[0].jelzo, "07:45");
        assert_eq!(lessons[0].becsengetes, "07:50");
        assert_eq!(lessons[0].kicsengetes, "");
    }

    #[test]
    fn rejects_bad_input() {
        let d = data();
        let mut f = valid();
        f.title = "  ".into();
        assert!(f.validate(&d, None).is_err());
        f.title = "x".repeat(81);
        assert!(f.validate(&d, None).is_err());

        let mut f = valid();
        f.title = "Normál".into();
        assert!(f.validate(&d, None).is_err(), "duplicate title");
        assert!(
            f.validate(&d, Some("s1")).is_ok(),
            "own title is fine when editing"
        );

        let mut f = valid();
        f.sounds[1] = "".into();
        assert!(f.validate(&d, None).unwrap_err().contains("becsengetés"));
        f.sounds[1] = "../../etc/passwd".into();
        assert!(f.validate(&d, None).unwrap_err().contains("nem létezik"));

        let mut f = valid();
        f.times[3][2] = "25:00".into();
        assert!(f.validate(&d, None).unwrap_err().contains("4. óra"));

        let mut f = valid();
        f.times[0] = Default::default();
        assert!(f.validate(&d, None).is_err(), "no times at all");
    }

    #[test]
    fn map_and_schedule_roundtrip() {
        let mut m = HashMap::new();
        m.insert("title".to_string(), "T".to_string());
        m.insert("sound_2".to_string(), "c".to_string());
        m.insert("t7_1".to_string(), "9:05".to_string());
        let f = FormValues::from_map(&m);
        assert_eq!(f.sounds[2], "c");
        assert_eq!(f.times[7][1], "9:05");
        let mut f2 = valid();
        f2.title = "Rövid".into();
        let (title, sounds, lessons) = f2.validate(&data(), None).unwrap();
        let s = Schedule {
            id: "x".into(),
            title,
            sounds,
            lessons,
        };
        assert_eq!(
            FormValues::from_schedule(&s).times[0],
            ["07:45", "07:50", ""]
        );
        assert_eq!(FormValues::from_schedule(&s).sounds, ["a", "b", "c"]);
    }
}
