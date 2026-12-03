// Linux input-event-codes.h values, stable across architectures.
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_ENTER: u16 = 28;
pub const KEY_TAB: u16 = 15;
pub const KEY_SPACE: u16 = 57;
pub const KEY_A: u16 = 30;
pub const KEY_1: u16 = 2;
pub const KEY_APOSTROPHE: u16 = 40;
pub const KEY_GRAVE: u16 = 41;
const LETTERS: [u16; 26] = [30,48,46,32,18,33,34,35,23,36,37,38,50,49,24,25,16,19,31,20,22,47,17,45,21,44];
const DIGITS: [u16; 10] = [11,2,3,4,5,6,7,8,9,10];
pub fn map(b: u8) -> Option<(u16, bool)> {
    match b {
        b'a'..=b'z' => Some((LETTERS[(b-b'a') as usize], false)),
        b'A'..=b'Z' => Some((LETTERS[(b-b'A') as usize], true)),
        b'0'..=b'9' => Some((DIGITS[(b-b'0') as usize], false)),
        b'\n' => Some((KEY_ENTER, false)), b'\t' => Some((KEY_TAB, false)), b' ' => Some((KEY_SPACE, false)),
        _ => {
            const PAIRS: &[(u8,u8,u16)] = &[(b'1',b'!',2),(b'2',b'@',3),(b'3',b'#',4),(b'4',b'$',5),(b'5',b'%',6),(b'6',b'^',7),(b'7',b'&',8),(b'8',b'*',9),(b'9',b'(',10),(b'0',b')',11),(b'-',b'_',12),(b'=',b'+',13),(b'[',b'{',26),(b']',b'}',27),(b';',b':',39),(b'\'',b'"',40),(b'`',b'~',41),(b'\\',b'|',43),(b',',b'<',51),(b'.',b'>',52),(b'/',b'?',53)];
            PAIRS.iter().find_map(|&(plain,shift,key)| if b == plain { Some((key,false)) } else if b == shift { Some((key,true)) } else { None })
        }
    }
}
pub fn keys() -> Vec<u16> {
    let mut keys: Vec<_> = (0x20..=0x7e).filter_map(map).map(|x| x.0).collect();
    keys.extend([KEY_LEFTSHIFT, KEY_ENTER, KEY_TAB, KEY_SPACE]); keys.sort_unstable(); keys.dedup(); keys
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn printable_ascii() {
        let mut pairs = std::collections::HashSet::new();
        for b in 0x20..=0x7e { assert!(pairs.insert(map(b).unwrap())); }
        assert_eq!(map(b'A'),Some((KEY_A,true))); assert_eq!(map(b'!'),Some((KEY_1,true)));
        assert_eq!(map(b'"'),Some((KEY_APOSTROPHE,true))); assert_eq!(map(b'~'),Some((KEY_GRAVE,true)));
        assert_eq!(map(0xc3),None);
    }
}
