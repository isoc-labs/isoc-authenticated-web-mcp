#![allow(missing_docs, clippy::unwrap_used)]
use isoc_site::{
    Site,
    madcap::{Metadata, Search, parse_amd, ranked},
};
#[test]
fn literal_only_and_bounds() {
    let parsed = parse_amd(r#"define({name:'한글', 'v':[1,true,null,],});"#).unwrap();
    assert_eq!(parsed.get("name").unwrap(), "한글");
    for invalid in [
        "define({a:1,a:2})",
        "define({a:call()})",
        "define({a:1+2})",
        "define({a:undefined})",
        "define({});alert(1)",
        "define([])",
    ] {
        assert!(parse_amd(invalid).is_err(), "{invalid}");
    }
    assert!(
        parse_amd(&format!(
            "define({{a:{}}})",
            "[".repeat(30) + "0" + &"]".repeat(30)
        ))
        .is_err()
    );
}
#[test]
fn exact_and_and_scoped_topics() {
    let site:Site=serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/home.htm","document_prefix":"/docs/","content_marker":"Private docs","search_index":"madcap"}"#).unwrap();
    let meta = Metadata::parse("define({s:['a','b'],t:[0,10]})").unwrap();
    assert_eq!(meta.stem_chunks, 2);
    assert!(Metadata::parse("define({s:['a'],t:[0,0]})").is_err());
    let mut search = Search::new("Azure vTAP").unwrap();
    search
        .add_stem("define({az:{Azure:[1,2,10,11]},tap:{vtap:[2,10,11]}})")
        .unwrap();
    let matches = search.matches(&meta);
    assert_eq!(matches.get(&0).unwrap(), &vec![2]);
    assert_eq!(matches.get(&1).unwrap(), &vec![10, 11]);
    let mut results = search
        .topics(
            &site,
            0,
            matches.get(&0).unwrap(),
            "define({'2':{u:'../azure.htm',t:'Azure vTAP'}})",
        )
        .unwrap();
    results.extend(search.topics(&site,1,matches.get(&1).unwrap(),"define({'10':{u:'../network.htm',t:'Network'},'11':{u:'https://evil.example.com/docs/a.htm',t:'Azure vTAP'}})").unwrap());
    let ranked = ranked(results);
    assert_eq!(ranked.len(), 2);
    assert_eq!(
        ranked.first().unwrap().url,
        "https://docs.example.com/docs/azure.htm"
    );
}

#[test]
fn title_phrase_and_full_document_rank_above_incidental_matches() {
    let site:Site=serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/home.htm","document_prefix":"/docs/","content_marker":"Private docs","search_index":"madcap"}"#).unwrap();
    let mut search = Search::new("Data Lake").unwrap();
    let results = search
        .topics(
            &site,
            0,
            &[1, 2, 3, 4, 5],
            r#"define({
        '1':{u:'../unrelated.htm',t:'Metadata lakeside'},
        '2':{u:'../generic.htm',t:'Lake data overview'},
        '3':{u:'../guide.htm',t:'Data Lake'},
        '4':{u:'../MicroContent/guide.htm',t:'Data Lake'},
        '5':{u:'../guide.htm',t:'Data Lake'}
    })"#,
        )
        .unwrap();
    let r = ranked(results);
    assert_eq!(r.len(), 3);
    assert!(r.first().unwrap().url.ends_with("/guide.htm"));
    assert!(r.get(1).unwrap().url.ends_with("/generic.htm"));
    assert!(r.last().unwrap().url.ends_with("/unrelated.htm"));
}
