use super::*;

fn names(t: &str) -> Vec<String> {
    scan(t).people.into_iter().map(|m| m.name).collect()
}

#[test]
fn ukrainian_forms() {
    let t = "Наказ підписав ректор Петренко Іван Васильович.\n\
             Доповідь Олени Миколаївни Коваленко та звіт Сидоренку Андрію Петровичу.\n\
             Керівник: доц. Бондар О.М., рецензент І. В. Мельник.\n";
    let n = names(t);
    assert!(n.contains(&"Петренко Іван Васильович".to_string()), "{n:?}");
    assert!(
        n.contains(&"Коваленко Олена Миколаївна".to_string()),
        "{n:?}"
    );
    assert!(
        n.contains(&"Сидоренко Андрій Петрович".to_string()),
        "{n:?}"
    );
    assert!(n.contains(&"Бондар О.М.".to_string()), "{n:?}");
    assert!(n.contains(&"Мельник І.В.".to_string()), "{n:?}");
}

#[test]
fn bibliography_authors_are_cited_staff_are_not() {
    let t = "Список джерел\n\
             12. Гончаренко Т.В. Адміністративне право : навч. посіб. К.: Вид-во, 2019. 210 с.\n\
             13. Carter E., Novak J. Data rules // Law Review. 2021. Vol. 3. pp. 1-9.\n\
             Завідувач кафедри доц. Мирошник О.П.\n";
    let s = scan(t);
    let cited = |n: &str| {
        s.people
            .iter()
            .find(|m| m.name.contains(n))
            .map(|m| m.cited)
    };
    assert_eq!(cited("Гончаренко"), Some(true));
    assert_eq!(cited("Carter"), Some(true));
    assert_eq!(cited("Мирошник"), Some(false));
}

#[test]
fn abstract_nouns_are_not_surnames() {
    let n = names("Відповідність Ольга Основна\nОрганізація Ірина Петрівна\n");
    assert!(
        n.iter()
            .all(|x| !x.starts_with("Відповідність") && !x.starts_with("Організація")),
        "{n:?}"
    );
}

#[test]
fn cjk_labels_honorific_strip_and_short_latin_surnames() {
    let r = super::lang::registry();
    assert!(!r.labels().iter().any(|l| l == "by"), "{:?}", r.labels());

    // CJK honorific `様` must be stripped and not glued into the name.
    let n_ja = names("佐藤太郎様");
    assert!(n_ja.contains(&"佐藤太郎".to_string()), "{n_ja:?}");
    assert!(n_ja.iter().all(|x| !x.contains('様')), "{n_ja:?}");

    // Short surnames `Ma`, `Do`, `An`, `Le` must not be blocked by function_word.
    let n_lat = names("Prepared by: John Ma, Peter Do, David An, Jean Le.");
    for expected in ["John Ma", "Peter Do", "David An", "Jean Le"] {
        assert!(n_lat.contains(&expected.to_string()), "{n_lat:?}");
    }
}

#[test]
fn statistical_rmid_roles_placeholders_and_geo_are_filtered() {
    // 1. Ukrainian roles that appear lowercase in the document (R_mid == 0) + placeholders
    let ua = "Договір укладено між сторонами. Замовник зобов'язується оплатити, \
              а представник замовника та позивач і відповідач підписують акт.\n\
              Замовник Микола Олександрович\n\
              Представник Микола Олександрович\n\
              Позивач Олександр Вікторович\n\
              Відповідач Сергій Миколайович\n\
              Укажите фамилию: Фамилия И.О.\n\
              Прізвище І.Б.\n\
              Ректор Петренко Микола Олександрович\n\
              Контакт: Коваленко Олена Миколаївна\n";
    let n_ua = names(ua);
    assert!(
        n_ua.contains(&"Петренко Микола Олександрович".to_string()),
        "{n_ua:?}"
    );
    assert!(
        n_ua.contains(&"Коваленко Олена Миколаївна".to_string()),
        "{n_ua:?}"
    );
    for bad in [
        "Замовник Микола Олександрович",
        "Представник Микола Олександрович",
        "Позивач Олександр Вікторович",
        "Відповідач Сергій Миколайович",
        "Фамилия И.О.",
        "Прізвище І.Б.",
    ] {
        assert!(
            !n_ua.contains(&bad.to_string()),
            "unexpected FP {bad} in {n_ua:?}"
        );
    }

    // 2. Latin geo/regime/org/initialism FPs
    let lat = "Week 4 covers the Franco Dictatorship and economic policy during the dictatorship.\n\
               Sites: Fraser Canyon, Charlotte Sound, Fraser Panel, Fraser Chum, Arctic Char.\n\
               Address: 1200 Blvd Bldg, D.O. City. Coast: Marina Italiana, Marina di Lizzano, W. Brytania.\n\
               Signed by Dr. Jane Smith, Paola De Caro, and Dariusz Ankiewicz.\n";
    let n_lat = names(lat);
    for ok in ["Jane Smith", "Paola De Caro", "Dariusz Ankiewicz"] {
        assert!(n_lat.contains(&ok.to_string()), "missed {ok} in {n_lat:?}");
    }
    for bad in [
        "Franco Dictatorship",
        "Fraser Canyon",
        "Charlotte Sound",
        "Fraser Panel",
        "Fraser Chum",
        "Arctic Char",
        "D.O. City",
        "Marina Italiana",
        "Marina di Lizzano",
        "W. Brytania",
    ] {
        assert!(
            !n_lat.contains(&bad.to_string()),
            "unexpected FP {bad} in {n_lat:?}"
        );
    }
}
