use std::fmt;

use anyhow::{bail, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

const WORDS: &[&str] = &[
    "amber",
    "anchor",
    "apricot",
    "arch",
    "arrow",
    "atlas",
    "autumn",
    "avenue",
    "badge",
    "bamboo",
    "banner",
    "barn",
    "beacon",
    "berry",
    "bison",
    "birch",
    "blossom",
    "bluebird",
    "boulder",
    "branch",
    "breeze",
    "brick",
    "brook",
    "button",
    "cabin",
    "cactus",
    "canvas",
    "carpet",
    "cedar",
    "cello",
    "cherry",
    "circle",
    "citron",
    "clover",
    "cobalt",
    "comet",
    "copper",
    "coral",
    "cricket",
    "crystal",
    "daisy",
    "dancer",
    "dawn",
    "delta",
    "denim",
    "desert",
    "diamond",
    "dinner",
    "dolphin",
    "doodle",
    "dragon",
    "drift",
    "drum",
    "eagle",
    "earth",
    "echo",
    "elm",
    "ember",
    "engine",
    "envelope",
    "falcon",
    "fern",
    "field",
    "fig",
    "finch",
    "firefly",
    "fjord",
    "flame",
    "flannel",
    "flint",
    "flower",
    "forest",
    "fossil",
    "fountain",
    "fox",
    "frost",
    "garden",
    "garlic",
    "gazelle",
    "ginger",
    "glacier",
    "globe",
    "glow",
    "golden",
    "grape",
    "graph",
    "grass",
    "guitar",
    "hammer",
    "harbor",
    "hazel",
    "helmet",
    "honey",
    "horizon",
    "hotel",
    "hummingbird",
    "iceberg",
    "igloo",
    "indigo",
    "insect",
    "island",
    "ivory",
    "jacket",
    "jasmine",
    "jigsaw",
    "jockey",
    "journey",
    "judge",
    "jungle",
    "juniper",
    "kettle",
    "kiwi",
    "ladder",
    "lagoon",
    "lantern",
    "lemon",
    "library",
    "lilac",
    "linen",
    "lizard",
    "lotus",
    "maple",
    "marble",
    "meadow",
    "melon",
    "mercury",
    "meteor",
    "mint",
    "mirror",
    "mittens",
    "monsoon",
    "morning",
    "mosaic",
    "mountain",
    "museum",
    "mustard",
    "napkin",
    "nectar",
    "needle",
    "neon",
    "nest",
    "newt",
    "night",
    "notebook",
    "oasis",
    "oatmeal",
    "ocean",
    "october",
    "olive",
    "onion",
    "opal",
    "orbit",
    "orchid",
    "otter",
    "outpost",
    "oxygen",
    "paddle",
    "palm",
    "panda",
    "papaya",
    "paper",
    "parade",
    "parcel",
    "pebble",
    "pepper",
    "phoenix",
    "piano",
    "pine",
    "planet",
    "plum",
    "pocket",
    "pollen",
    "pond",
    "popcorn",
    "poppy",
    "prairie",
    "quartz",
    "quilt",
    "rabbit",
    "radar",
    "rainbow",
    "raven",
    "recipe",
    "reef",
    "ribbon",
    "river",
    "robin",
    "rocket",
    "rose",
    "rubber",
    "saffron",
    "sailboat",
    "salad",
    "sandal",
    "sapphire",
    "saturn",
    "scarlet",
    "school",
    "season",
    "shadow",
    "shampoo",
    "shelter",
    "ship",
    "silver",
    "sketch",
    "skyline",
    "slipper",
    "smoke",
    "snail",
    "snow",
    "soccer",
    "soda",
    "solar",
    "sparrow",
    "sphinx",
    "spider",
    "sprout",
    "stadium",
    "starfish",
    "station",
    "stereo",
    "stone",
    "storm",
    "strawberry",
    "sugar",
    "sunrise",
    "sweater",
    "table",
    "tangerine",
    "teapot",
    "thunder",
    "ticket",
    "tiger",
    "timber",
    "toaster",
    "tomato",
    "topaz",
    "tractor",
    "traffic",
    "travel",
    "tulip",
    "tunnel",
    "turquoise",
    "turtle",
    "umbrella",
    "unicorn",
    "uniform",
    "valley",
    "vanilla",
    "velvet",
    "violet",
    "volcano",
    "waffle",
    "walnut",
    "water",
    "whistle",
    "willow",
    "window",
    "winter",
    "wizard",
    "yacht",
    "yogurt",
    "zephyr",
    "zinc",
];

pub struct GeneratedSecret {
    value: Zeroizing<String>,
    pub entropy_bits: f64,
    pub entropy_note: &'static str,
}

impl GeneratedSecret {
    pub fn expose(&self) -> &str {
        self.value.as_str()
    }

    pub fn into_zeroizing(self) -> Zeroizing<String> {
        self.value
    }
}

impl fmt::Debug for GeneratedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GeneratedSecret")
            .field("value", &"[REDACTED]")
            .field("entropy_bits", &self.entropy_bits)
            .field("entropy_note", &self.entropy_note)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    pub require_each_enabled_class: bool,
    pub excluded_characters: String,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 32,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
            require_each_enabled_class: true,
            excluded_characters: String::new(),
        }
    }
}

impl PasswordOptions {
    pub fn validate(&self) -> Result<()> {
        if !(8..=4096).contains(&self.length) {
            bail!("password length must be between 8 and 4096 characters");
        }
        if !(self.lowercase || self.uppercase || self.digits || self.symbols) {
            bail!("at least one password character class must be enabled");
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: char,
    pub capitalize_random_words: bool,
    pub append_two_digits: bool,
    pub unique_words: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 12,
            separator: '-',
            capitalize_random_words: false,
            append_two_digits: false,
            unique_words: false,
        }
    }
}

impl PassphraseOptions {
    pub fn validate(&self) -> Result<()> {
        if !(3..=64).contains(&self.words) {
            bail!("passphrase word count must be between 3 and 64");
        }
        if self.separator.is_control() || self.separator.is_alphanumeric() {
            bail!("passphrase separator must be a visible non-alphanumeric character");
        }
        if self.unique_words && self.words > WORDS.len() {
            bail!("unique word count exceeds the built-in word list size");
        }
        Ok(())
    }
}

pub fn generate_password(options: &PasswordOptions) -> Result<GeneratedSecret> {
    options.validate()?;
    let excluded: Vec<char> = options.excluded_characters.chars().collect();
    let mut groups = Vec::new();
    if options.lowercase {
        groups.push(filter_alphabet(
            "abcdefghijklmnopqrstuvwxyz",
            options,
            &excluded,
        ));
    }
    if options.uppercase {
        groups.push(filter_alphabet(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            options,
            &excluded,
        ));
    }
    if options.digits {
        groups.push(filter_alphabet("0123456789", options, &excluded));
    }
    if options.symbols {
        groups.push(filter_alphabet(
            "!@#$%^&*()-_=+[]{}:,.?/~",
            options,
            &excluded,
        ));
    }
    if groups.iter().any(String::is_empty) {
        bail!("an enabled character class is empty after applying exclusions");
    }
    if options.require_each_enabled_class && options.length < groups.len() {
        bail!("password length is too short to include every enabled character class");
    }
    let alphabet = groups.concat();
    if alphabet
        .chars()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != alphabet.len()
    {
        bail!("password character classes contain duplicate symbols");
    }
    let mut chars = Vec::with_capacity(options.length);
    if options.require_each_enabled_class {
        for group in &groups {
            chars.push(random_char(group)?);
        }
    }
    while chars.len() < options.length {
        chars.push(random_char(&alphabet)?);
    }
    secure_shuffle(&mut chars);
    let value = chars.into_iter().collect::<String>();
    let entropy = if options.require_each_enabled_class {
        constrained_entropy(&groups, options.length)
    } else {
        (options.length as f64) * (alphabet.len() as f64).log2()
    };
    Ok(GeneratedSecret {
        value: Zeroizing::new(value),
        entropy_bits: entropy,
        entropy_note: "estimate assumes independent uniform operating-system random samples",
    })
}

pub fn generate_passphrase(options: &PassphraseOptions) -> Result<GeneratedSecret> {
    options.validate()?;
    let mut selected = Vec::with_capacity(options.words);
    let mut used = std::collections::BTreeSet::new();
    while selected.len() < options.words {
        let mut index = random_below(WORDS.len())?;
        if options.unique_words {
            while used.contains(&index) {
                index = random_below(WORDS.len())?;
            }
            used.insert(index);
        }
        selected.push(index);
    }
    let mut words: Vec<String> = selected
        .into_iter()
        .map(|index| {
            let mut word = WORDS[index].to_owned();
            if options.capitalize_random_words && random_below(2).unwrap_or(0) == 1 {
                if let Some(first) = word.get_mut(0..1) {
                    first.make_ascii_uppercase();
                }
            }
            word
        })
        .collect();
    if options.append_two_digits {
        let suffix = random_below(100)?;
        words.push(format!("{suffix:02}"));
    }
    let value = words.join(&options.separator.to_string());
    let entropy = if options.unique_words {
        (0..options.words)
            .map(|index| ((WORDS.len() - index) as f64).log2())
            .sum::<f64>()
    } else {
        (options.words as f64) * (WORDS.len() as f64).log2()
    } + if options.append_two_digits {
        100f64.log2()
    } else {
        0.0
    } + if options.capitalize_random_words {
        options.words as f64
    } else {
        0.0
    };
    Ok(GeneratedSecret {
        value: Zeroizing::new(value),
        entropy_bits: entropy,
        entropy_note: "estimate is based on the fixed 256-word list and independent random choices",
    })
}

pub fn word_list_size() -> usize {
    WORDS.len()
}

fn filter_alphabet(source: &str, options: &PasswordOptions, excluded: &[char]) -> String {
    source
        .chars()
        .filter(|character| {
            (!options.avoid_ambiguous || !"0O1lI|`'\"".contains(*character))
                && !excluded.contains(character)
        })
        .collect()
}

fn random_char(group: &str) -> Result<char> {
    let chars: Vec<char> = group.chars().collect();
    let index = random_below(chars.len())?;
    Ok(chars[index])
}

fn random_below(upper: usize) -> Result<usize> {
    if upper == 0 || upper > u32::MAX as usize {
        bail!("random sampling range is invalid");
    }
    let upper = upper as u32;
    let rejection = upper.wrapping_neg() % upper;
    loop {
        let value = OsRng.next_u32();
        if value >= rejection {
            return Ok((value % upper) as usize);
        }
    }
}

fn secure_shuffle<T>(values: &mut [T]) {
    for index in (1..values.len()).rev() {
        let upper = index + 1;
        if let Ok(other) = random_below(upper) {
            values.swap(index, other);
        }
    }
}

fn constrained_entropy(groups: &[String], length: usize) -> f64 {
    let alphabet_size: usize = groups.iter().map(String::len).sum();
    let mut terms = Vec::new();
    for subset in 0usize..(1usize << groups.len()) {
        let included = subset.count_ones() as i32;
        let removed: usize = groups
            .iter()
            .enumerate()
            .filter(|(index, _)| subset & (1 << index) != 0)
            .map(|(_, group)| group.len())
            .sum();
        let remaining = alphabet_size.saturating_sub(removed);
        if remaining == 0 {
            continue;
        }
        let log_term = (length as f64) * (remaining as f64).log2();
        terms.push((if included % 2 == 0 { 1.0 } else { -1.0 }, log_term));
    }
    let maximum = terms
        .iter()
        .filter(|(sign, _)| *sign > 0.0)
        .map(|(_, log_term)| *log_term)
        .fold(f64::NEG_INFINITY, f64::max);
    let scaled_count: f64 = terms
        .iter()
        .map(|(sign, log_term)| sign * 2f64.powf(log_term - maximum))
        .sum();
    if scaled_count <= 0.0 || !scaled_count.is_finite() {
        return (length as f64) * (alphabet_size as f64).log2();
    }
    maximum + scaled_count.log2()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_password_obeys_enabled_classes_and_exclusions() {
        let options = PasswordOptions {
            length: 40,
            avoid_ambiguous: true,
            excluded_characters: "@#".to_owned(),
            ..PasswordOptions::default()
        };
        let generated = generate_password(&options).unwrap();
        let value = generated.expose();
        assert_eq!(value.chars().count(), 40);
        assert!(value.chars().any(char::is_lowercase));
        assert!(value.chars().any(char::is_uppercase));
        assert!(value.chars().any(char::is_numeric));
        assert!(value.chars().any(|character| !character.is_alphanumeric()));
        assert!(!value.chars().any(|character| "0O1lI@#".contains(character)));
        assert!(generated.entropy_bits > 100.0);
    }

    #[test]
    fn password_length_and_alphabet_constraints_are_enforced() {
        let mut options = PasswordOptions {
            length: 3,
            ..PasswordOptions::default()
        };
        assert!(generate_password(&options).is_err());
        options.length = 20;
        options.symbols = false;
        options.digits = false;
        options.uppercase = false;
        options.lowercase = true;
        options.excluded_characters = "abcdefghijklmnopqrstuvwxyz".to_owned();
        assert!(generate_password(&options).is_err());
    }

    #[test]
    fn generated_passphrase_reports_entropy_from_the_embedded_word_count() {
        assert_eq!(word_list_size(), 264);
        let phrase = generate_passphrase(&PassphraseOptions::default()).unwrap();
        assert_eq!(phrase.expose().split('-').count(), 12);
        assert!((phrase.entropy_bits - 12.0 * 264f64.log2()).abs() < f64::EPSILON * 8.0);
        assert!(!format!("{phrase:?}").contains(phrase.expose()));
    }

    #[test]
    fn unique_passphrases_do_not_repeat_words() {
        let options = PassphraseOptions {
            words: 12,
            unique_words: true,
            append_two_digits: true,
            ..PassphraseOptions::default()
        };
        let phrase = generate_passphrase(&options).unwrap();
        let words: Vec<_> = phrase.expose().split('-').collect();
        assert_eq!(words.len(), 13);
        let distinct: std::collections::BTreeSet<_> = words[..12].iter().collect();
        assert_eq!(distinct.len(), 12);
        assert!(phrase.entropy_bits > 90.0);
    }

    #[test]
    fn option_validation_rejects_unsafe_separators() {
        let options = PassphraseOptions {
            separator: 'A',
            ..PassphraseOptions::default()
        };
        assert!(options.validate().is_err());
    }
}
