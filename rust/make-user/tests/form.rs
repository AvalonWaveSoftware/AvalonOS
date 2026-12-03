use make_user::{Field, Form, valid_name};

#[test]
fn names_and_resume_navigation() {
    assert!(valid_name("root", &mut |_| true).is_some());
    assert!(valid_name("-bad", &mut |_| true).is_some());
    assert!(valid_name("alice", &mut |_| true).is_none());
    let mut form = Form::new(true);
    assert!(form.field() == Field::Root);
    form.previous();
    assert!(form.field() == Field::GrubConfirm);
    form.next();
    assert!(form.field() == Field::Root);
}

#[test]
fn empty_root_allowed_grub_required() {
    let mut form = Form::new(true);
    let err = form.validate(|_, _| Ok(()), |_| true).err().unwrap();
    assert!(err.0 == Field::Grub);
    form.next(); form.next();
    for c in b"synthetic-fixture" { form.push(*c); }
    form.next();
    for c in b"synthetic-fixture" { form.push(*c); }
    assert!(form.validate(|_, _| Ok(()), |_| true).is_ok());
}

fn fill(form: &mut Form, text: &[u8]) {
    for ch in text { form.push(*ch); }
    form.next();
}

#[test]
fn checks_all_confirmations_before_commit() {
    let mut form = Form::new(false);
    fill(&mut form, b"testaccount");
    fill(&mut form, b"fixture9");
    fill(&mut form, b"fixture9");
    fill(&mut form, b"rootfixture9long");
    fill(&mut form, b"different");
    fill(&mut form, b"grubfixture9long");
    fill(&mut form, b"grubfixture9long");
    let result = form.validate(|_, _| Ok(()), |_| true);
    assert!(matches!(result, Err((Field::RootConfirm, _))));
}

#[test]
fn quality_is_required_for_both_nonempty_root_and_grub() {
    let mut form = Form::new(true);
    fill(&mut form, b"fixture-root9-long");
    fill(&mut form, b"fixture-root9-long");
    fill(&mut form, b"fixture-grub9-long");
    fill(&mut form, b"fixture-grub9-long");
    let mut seen = Vec::new();
    assert!(form.validate(|f, _| { seen.push(f); Ok(()) }, |_| true).is_ok());
    assert!(seen.as_slice() == [Field::Root, Field::Grub]);
    assert!(matches!(form.validate(|_, _| Err("rejected".into()), |_| true), Err((Field::Root, _))));
}

#[test]
fn caps_input_and_erases_backspaced_byte() {
    let mut form = Form::new(false);
    for _ in 0..100 { form.push(b'a'); }
    assert_eq!(form.value(Field::Username).len(), 64);
    form.backspace();
    assert_eq!(form.value(Field::Username).len(), 63);
}

#[test]
fn error_selection_respects_resume_read_only_fields() {
    let mut form = Form::new(true);
    form.select(Field::Username);
    assert!(form.field() == Field::Root);
    form.select(Field::GrubConfirm);
    assert!(form.field() == Field::GrubConfirm);
}

#[test]
fn names_match_shared_python_reference_fixtures() {
    let fixtures = include_str!("../../../testing/offline/fixtures/rust-parity/make-user/names.tsv");
    for line in fixtures.lines() {
        let mut columns = line.split('\t');
        let raw_name = columns.next().unwrap();
        let state = columns.next().unwrap();
        let expected = columns.next().unwrap();
        assert!(columns.next().is_none());
        let name = if raw_name == "<empty>" { "" } else { raw_name };
        let actual = valid_name(name, &mut |_| state != "taken").unwrap_or("OK");
        assert_eq!(actual, expected, "name fixture: {name}");
    }
}
