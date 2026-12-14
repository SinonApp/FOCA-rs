//! Latin-script names (English, German, French, Spanish, Portuguese, Italian, Polish, Czech,
//! Turkish, transliterated Arabic/Persian/Hebrew/Slavic): given name + optional middle names
//! or initials + optional particles (`von`, `de la`, `bin`) + surname + optional suffix
//! (`Jr.`, `III`), `Last, First`, initials (`J. R. Smith`, `Smith J.`), honorifics
//! (`Dr.`, `Herr`, `Mme`).

use super::lang::{fold, registry, Script};
use super::morph::title_case;
use super::{init_gap, is_cap, is_upper, spaced, Found, Kind, NameForm, Tok, Vocab};

fn latin(t: &Tok) -> bool {
    Script::of_word(t.text) == Script::Latin
}

fn capish(w: &str) -> bool {
    is_cap(w) || (is_upper(w) && w.chars().count() >= 3)
}

/// A surname candidate: capitalised Latin word, not a stop word, not a given name only, not
/// written in lowercase elsewhere in the document.
/// Document structure words that precede a letter or number (`Exhibit A`, `Annex B`), never a
/// surname.
fn is_heading_word(w: &str) -> bool {
    const WORDS: &[&str] = &[
        "exhibit",
        "annex",
        "article",
        "schedule",
        "appendix",
        "section",
        "figure",
        "table",
        "chapter",
        "clause",
        "attachment",
        "addendum",
        "part",
        "item",
        "note",
        "form",
    ];
    WORDS.iter().any(|x| w.eq_ignore_ascii_case(x))
}

/// Street, place and institution words that immediately precede a commemorative name
/// (`Calle Miguel de Cervantes`, `IES Juan Ramón Jiménez`, `Rue François Mitterand`,
/// `Via A. Moro`, `Lycée Léo Lagrange`), which names a place/school rather than a staff member.
fn is_place_or_inst_prefix(w: &str) -> bool {
    const WORDS: &[&str] = &[
        // ES
        "calle",
        "av",
        "avda",
        "avenida",
        "plaza",
        "pza",
        "paseo",
        "camino",
        "carretera",
        "ctra",
        "ronda",
        "travesía",
        "travesia",
        "glorieta",
        "ies",
        "ceip",
        "cp",
        "cra",
        "cifp",
        "colegio",
        "instituto",
        "escuela",
        "biblioteca",
        "hospital",
        "centro",
        "teatro",
        "museo",
        "parque",
        "estadio",
        "auditorio",
        "palacio",
        "iglesia",
        "catedral",
        "basílica",
        "basilica",
        "ermita",
        "monasterio",
        "puente",
        "estación",
        "estacion",
        "aeropuerto",
        "universidad",
        "fundación",
        "fundacion",
        // FR
        "rue",
        "avenue",
        "boulevard",
        "bd",
        "place",
        "impasse",
        "allée",
        "allee",
        "chemin",
        "cours",
        "quai",
        "square",
        "passage",
        "route",
        "lycée",
        "lycee",
        "collège",
        "college",
        "école",
        "ecole",
        "université",
        "universite",
        "bibliothèque",
        "bibliotheque",
        "hôpital",
        "hopital",
        "théâtre",
        "theatre",
        "musée",
        "musee",
        "parc",
        "stade",
        "gare",
        "mairie",
        "commune",
        "quartier",
        "résidence",
        "residence",
        "cité",
        "cite",
        // IT
        "via",
        "viale",
        "piazza",
        "piazzale",
        "corso",
        "largo",
        "vicolo",
        "strada",
        "frazione",
        "località",
        "localita",
        "lido",
        "marina",
        "istituto",
        "scuola",
        "liceo",
        "università",
        "universita",
        "ospedale",
        "parco",
        "stadio",
        "chiesa",
        "stazione",
        // PL
        "ul",
        "ulica",
        "al",
        "aleja",
        "pl",
        "plac",
        "os",
        "osiedle",
        "rynek",
        "szkoła",
        "szkola",
        "liceum",
        "uniwersytet",
        "szpital",
        "teatr",
        "muzeum",
        "dworzec",
        // DE
        "straße",
        "strasse",
        "platz",
        "weg",
        "gasse",
        "ring",
        "schule",
        "gymnasium",
        "universität",
        "universitat",
        "krankenhaus",
        "klinik",
        "theater",
        "museum",
        "park",
        "bahnhof",
        "stiftung",
        // EN / generic geo & saints
        "mount",
        "mt",
        "lake",
        "river",
        "fort",
        "port",
        "cape",
        "st",
        "saint",
        "san",
        "santa",
        "santo",
        "são",
        "sao",
        "sankt",
        "school",
        "university",
        "library",
        "station",
        "airport",
        "bridge",
        "hotel",
        "church",
        "cathedral",
        "building",
        "house",
        "hall",
        "centre",
        "center",
        "academy",
        "clinic",
    ];
    let f = fold(w);
    WORDS.contains(&f.as_str())
}

/// Street, geographic, building or company-form suffixes (`William St`, `Fraser Valley`,
/// `Alba Marina Stabilimenti`, `I. Rynek`).
fn is_place_or_org_suffix(w: &str) -> bool {
    const WORDS: &[&str] = &[
        "street",
        "st",
        "road",
        "rd",
        "avenue",
        "ave",
        "boulevard",
        "blvd",
        "drive",
        "dr",
        "lane",
        "ln",
        "way",
        "close",
        "court",
        "ct",
        "place",
        "square",
        "crescent",
        "terrace",
        "gardens",
        "park",
        "bridge",
        "valley",
        "canyon",
        "sound",
        "panel",
        "dictatorship",
        "regime",
        "chum",
        "char",
        "italiana",
        "brytania",
        "city",
        "bldg",
        "resources",
        "energy",
        "display",
        "river",
        "lake",
        "bay",
        "island",
        "creek",
        "harbour",
        "harbor",
        "hill",
        "hills",
        "mount",
        "mountain",
        "beach",
        "point",
        "station",
        "airport",
        "school",
        "college",
        "university",
        "hospital",
        "library",
        "museum",
        "centre",
        "center",
        "building",
        "house",
        "hall",
        "tower",
        "church",
        "strasse",
        "straße",
        "platz",
        "weg",
        "allee",
        "schule",
        "gymnasium",
        "klinik",
        "stabilimenti",
        "rynek",
        "proceedings",
        "ifmp",
        "gmbh",
        "ltd",
        "llc",
        "inc",
        "corp",
        "plc",
        "ag",
        "kg",
        "ohg",
    ];
    let f = fold(w);
    WORDS.contains(&f.as_str())
}

/// Roman numerals that appear as monarch/pope/street regnal numbers (`Carlos III`, `Alfonso XIII`),
/// not surnames of living people.
fn is_roman_numeral(w: &str) -> bool {
    matches!(
        fold(w).as_str(),
        "ii" | "iii"
            | "iv"
            | "vi"
            | "vii"
            | "viii"
            | "ix"
            | "xi"
            | "xii"
            | "xiii"
            | "xiv"
            | "xv"
            | "xvi"
            | "xvii"
            | "xviii"
    )
}

/// Initialisms that look like `A.B.` initials (`U.K. Shell`, `B.V. Rosarium`, `U.S. Army`).
fn is_non_person_inits(inits: &str) -> bool {
    matches!(
        inits,
        "U.K."
            | "U.S."
            | "U.S.A."
            | "E.U."
            | "B.V."
            | "N.V."
            | "S.A."
            | "S.L."
            | "S.R.L."
            | "S.P.A."
            | "A.G."
            | "P.O."
            | "D.O."
            | "S.P."
            | "E.F."
            | "N.B."
            | "E.G."
            | "I.E."
    )
}

/// Short common function words that are also widespread family names (`Ma`, `Do`, `An`, `Le`).
fn is_short_surname(w: &str) -> bool {
    matches!(
        fold(w).as_str(),
        "ma" | "do"
            | "an"
            | "le"
            | "li"
            | "wu"
            | "yu"
            | "he"
            | "lu"
            | "xu"
            | "hu"
            | "ye"
            | "su"
            | "du"
    )
}

fn surname_ok(t: &Tok, v: &Vocab) -> bool {
    let r = registry();
    t.kind == Kind::Word
        && latin(t)
        && capish(t.text)
        && t.text.chars().count() >= 2
        && !t
            .text
            .split('-')
            .skip(1)
            .any(|p| p.starts_with(char::is_lowercase))
        && !r.stop(t.text)
        && !r.honorific(t.text)
        && (!r.function_word(t.text) || is_short_surname(t.text))
        && !is_place_or_org_suffix(t.text)
        && !is_roman_numeral(t.text)
        && !v.common(t.text)
}

fn given_ok(t: &Tok) -> bool {
    let r = registry();
    t.kind == Kind::Word
        && latin(t)
        && is_cap(t.text)
        && r.given(t.text).is_some()
        && !r.stop(t.text)
}

fn disp(w: &str) -> String {
    if is_upper(w) {
        title_case(w)
    } else {
        w.to_string()
    }
}

/// Gap between tokens of one name: spaces, or an initial's dot.
fn joined(line: &str, a: &Tok, b: &Tok) -> bool {
    if a.kind == Kind::Init {
        init_gap(line, a, b)
    } else {
        spaced(line, a, b)
    }
}

/// Extends a name to the right over particles, a surname, an optional second surname
/// (Spanish/Portuguese) and a suffix. Returns (surname parts, last token index used).
fn tail(line: &str, t: &[Tok], from: usize, v: &Vocab, lang: &str) -> Option<(Vec<String>, usize)> {
    let r = registry();
    let mut parts: Vec<String> = Vec::new();
    let mut k = from;
    // Particles: `van der`, `de la`, `bin`, `al`.
    while let Some(p) = t.get(k) {
        let prev = &t[k - 1];
        let lower = p.text.chars().next().is_some_and(char::is_lowercase);
        // `De Luca`, `Di Maio`, `Van Dyke`: a capitalised particle needs a surname after it.
        let cap_ok = !lower
            && t.get(k + 1).is_some_and(|n| {
                spaced(line, p, n) && surname_ok(n, v) && r.given(n.text).is_none()
            });
        if p.kind == Kind::Word && r.particle(p.text) && (lower || cap_ok) && joined(line, prev, p)
        {
            parts.push(p.text.to_string());
            k += 1;
        } else {
            break;
        }
    }
    let s = t.get(k)?;
    if !joined(line, &t[k - 1], s) || !surname_ok(s, v) {
        return None;
    }
    // A second capitalised given name is a middle name, not the surname, when more follows.
    parts.push(disp(s.text));
    let mut last = k;
    let compound = matches!(lang, "es" | "pt")
        || t.get(k + 1)
            .is_some_and(|n| n.kind == Kind::Word && fold(n.text) == "y");
    if compound {
        let mut j = k + 1;
        if t.get(j).is_some_and(|n| {
            fold(n.text) == "y"
                || r.particle(n.text) && n.text.chars().next().is_some_and(char::is_lowercase)
        }) {
            j += 1;
        }
        if let Some(n) = t.get(j) {
            if joined(line, &t[j - 1], n) && surname_ok(n, v) && r.given(n.text).is_none() {
                for x in &t[k + 1..=j] {
                    parts.push(disp(x.text));
                }
                last = j;
            }
        }
    }
    if let Some(n) = t.get(last + 1) {
        let gap = &line[t[last].e..n.s];
        if (gap.trim() == "," || gap.trim().is_empty())
            && gap.len() <= 3
            && r.after(n.text)
            && !n.text.chars().all(char::is_lowercase)
        {
            parts.push(n.text.trim_end_matches('.').to_string());
            last += 1;
        }
    }
    Some((parts, last))
}

fn match_at(
    line: &str,
    t: &[Tok],
    i: usize,
    v: &Vocab,
    lang: &'static str,
) -> Option<(Found, usize)> {
    let r = registry();
    let a = t.get(i)?;
    let mk = |name: String, form, s, e| Found {
        name,
        form,
        s,
        e,
        lang,
    };
    // Honorific + two or more capitalised words: a name even without a dictionary hit.
    if a.kind == Kind::Word && r.honorific(a.text) && latin(a) {
        let mut k = i + 1;
        if line[a.e..].starts_with('.') {
            // `Dr.` / `Prof. Dr.`
        }
        while t.get(k).is_some_and(|x| r.honorific(x.text)) {
            k += 1;
        }
        let first = t.get(k)?;
        let gap = &line[t[k - 1].e..first.s];
        if gap.trim_start_matches('.').trim().is_empty()
            && gap.len() <= 4
            && first.kind == Kind::Word
            && capish(first.text)
            && !r.stop(first.text)
            && latin(first)
        {
            if let Some((parts, last)) = tail(line, t, k + 1, v, lang) {
                let name = format!("{} {}", disp(first.text), parts.join(" "));
                return Some((
                    mk(name, NameForm::GivenSurname, first.s, t[last].e),
                    last + 1 - i,
                ));
            }
        }
    }
    // Given [Middle | I.]* [particles] Surname [Suffix].
    if given_ok(a)
        && !(lang == "fr" && matches!(fold(a.text).as_str(), "les" | "des"))
        && !(r.ambiguous(a.text)
            && t.get(i + 1)
                .is_some_and(|n| n.kind != Kind::Init && !is_upper(n.text)))
    {
        let mut k = i + 1;
        let mut middle: Vec<String> = Vec::new();
        while let Some(m) = t.get(k) {
            let next_is_name = t
                .get(k + 1)
                .is_some_and(|n| joined(line, m, n) && n.kind == Kind::Word && capish(n.text));
            if m.kind == Kind::Init && latin(m) && joined(line, &t[k - 1], m) && middle.len() < 3 {
                middle.push(format!("{}.", m.text));
                k += 1;
            } else if given_ok(m) && next_is_name && joined(line, &t[k - 1], m) && middle.len() < 2
            {
                middle.push(m.text.to_string());
                k += 1;
            } else {
                break;
            }
        }
        if let Some((parts, last)) = tail(line, t, k, v, lang) {
            // The surname must not be a plain given name unless it is in capitals.
            let sur_tok = &t[last.min(t.len() - 1)];
            // (`Mary Ann` is two given names; `Jean-Pierre Martin` is a person).
            let only_given = parts.len() == 1
                && r.given(sur_tok.text).is_some()
                && !is_upper(sur_tok.text)
                && !a.text.contains('-')
                && middle.is_empty();
            // Italian coastal towns (`Marina di Lizzano`, `Marina di Carrara`), not a person.
            let it_coast = fold(a.text) == "marina"
                && parts
                    .first()
                    .is_some_and(|p| matches!(fold(p).as_str(), "di" | "del" | "della"));
            if !only_given && !it_coast {
                let mut name = a.text.to_string();
                for m in &middle {
                    name.push(' ');
                    name.push_str(m);
                }
                name.push(' ');
                name.push_str(&parts.join(" "));
                let form = if middle.is_empty() {
                    NameForm::GivenSurname
                } else {
                    NameForm::Full
                };
                return Some((mk(name, form, a.s, t[last].e), last + 1 - i));
            }
        }
    }
    // Last, First [Middle]: `Carter, Emily`.
    if let (Some(b), true) = (t.get(i + 1), surname_ok(a, v)) {
        let gap = &line[a.e..b.s];
        if gap.trim() == "," && gap.len() <= 3 && given_ok(b) && r.given(a.text).is_none() {
            let follow = t.get(i + 2).is_some_and(|c| {
                spaced(line, b, c)
                    && c.kind == Kind::Word
                    && capish(c.text)
                    && r.given(c.text).is_none()
            });
            if !follow {
                return Some((
                    mk(
                        format!("{} {}", b.text, disp(a.text)),
                        NameForm::GivenSurname,
                        a.s,
                        b.e,
                    ),
                    2,
                ));
            }
        }
    }
    // Initials: `J. Smith`, `J.R. Smith`.
    if a.kind == Kind::Init
        && latin(a)
        && !line[..a.s].ends_with('.')
        && !line[..a.s]
            .trim_end()
            .ends_with(|c: char| c.is_alphanumeric() && c.is_lowercase())
    {
        let mut k = i;
        let mut inits = String::new();
        while let Some(x) = t.get(k) {
            if x.kind == Kind::Init && latin(x) && (k == i || init_gap(line, &t[k - 1], x)) {
                inits.push_str(x.text);
                inits.push('.');
                k += 1;
            } else {
                break;
            }
        }
        if !is_non_person_inits(&inits) {
            if let Some((parts, last)) = tail(line, t, k, v, lang) {
                let sur = &t[last.min(t.len() - 1)];
                if r.given(sur.text).is_none()
                    && (inits.len() >= 4
                        || r.surname_suffix(sur.text)
                        || sur.text.chars().count() >= 4)
                {
                    return Some((
                        mk(
                            format!("{inits} {}", parts.join(" ")),
                            NameForm::Initials,
                            a.s,
                            t[last].e,
                        ),
                        last + 1 - i,
                    ));
                }
            }
        }
    }
    // Citation style: `Smith J.`, `Kowalski J. A.` (not `Exhibit A, 2024`, `Annex B (draft)`).
    if surname_ok(a, v) && r.given(a.text).is_none() && !is_heading_word(a.text) {
        let mut k = i + 1;
        let mut inits = String::new();
        while let Some(x) = t.get(k) {
            if x.kind == Kind::Init && latin(x) && joined(line, &t[k - 1], x) && inits.len() < 6 {
                inits.push_str(x.text);
                inits.push('.');
                k += 1;
            } else {
                break;
            }
        }
        let after = t.get(k - 1).map(|x| &line[x.e..]).unwrap_or("");
        let end_ok = after.starts_with('.')
            && after[1..].trim_start().chars().next().is_none_or(|c| {
                matches!(c, ',' | ';' | '(' | ')') || c.is_ascii_digit() || c.is_uppercase()
            });
        let cited = after
            .get(1..)
            .is_some_and(|x| x.trim_start().starts_with(['(', ',', ';']));
        if !inits.is_empty() && end_ok && (inits.len() >= 4 || cited || r.surname_suffix(a.text)) {
            let e = t[k - 1].e + 1;
            return Some((
                mk(
                    format!("{inits} {}", disp(a.text)),
                    NameForm::Initials,
                    a.s,
                    e,
                ),
                k - i,
            ));
        }
    }
    None
}

/// `true` when the token immediately before `i` (or one short preposition before it, like
/// `de`/`del`/`la`/`du`/`des`) is a street, place or institution prefix on the same phrase.
fn preceded_by_place(line: &str, t: &[Tok], i: usize) -> bool {
    if i == 0 {
        return false;
    }
    let clean_gap = |a: &Tok, b: &Tok| -> bool {
        let g = &line[a.e..b.s];
        g.len() <= 5
            && !g.contains([',', ';', ':', '\t', '|', '(', ')', '[', ']'])
            && g.chars()
                .all(|c| c.is_whitespace() || matches!(c, '.' | '/' | '-' | '\'' | '’' | '«' | '"'))
    };
    let p1 = &t[i - 1];
    if !clean_gap(p1, &t[i]) {
        return false;
    }
    if is_place_or_inst_prefix(p1.text) {
        return true;
    }
    // `Calle de Miguel de Cervantes`, `Plaza del Rey`, `Rue du Docteur ...`, `École d'Art`
    if i >= 2
        && matches!(
            fold(p1.text).as_str(),
            "de" | "del"
                | "la"
                | "el"
                | "los"
                | "las"
                | "du"
                | "des"
                | "d"
                | "di"
                | "della"
                | "dei"
        )
        && clean_gap(&t[i - 2], p1)
        && is_place_or_inst_prefix(t[i - 2].text)
    {
        return true;
    }
    false
}

/// `true` when the token immediately after `last_idx` is a street/place/company suffix
/// (`John Smith Street`, `Carl von Ossietzky Universität`, `A. Smith GmbH`).
fn followed_by_place_or_org(line: &str, t: &[Tok], last_idx: usize) -> bool {
    let Some(next) = t.get(last_idx + 1) else {
        return false;
    };
    spaced(line, &t[last_idx], next) && is_place_or_org_suffix(next.text)
}

pub fn find(line: &str, t: &[Tok], v: &Vocab, lang: &'static str) -> Vec<Found> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if !t[i].text.chars().next().is_some_and(char::is_uppercase) || !latin(&t[i]) {
            i += 1;
            continue;
        }
        match match_at(line, t, i, v, lang) {
            Some((f, used)) => {
                let last_idx = (i + used).saturating_sub(1).min(t.len() - 1);
                if !preceded_by_place(line, t, i) && !followed_by_place_or_org(line, t, last_idx) {
                    out.push(f);
                }
                i += used.max(1);
            }
            None => i += 1,
        }
    }
    out
}
