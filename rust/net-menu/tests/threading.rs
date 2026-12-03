use net_menu_core::in_thread;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[test]
fn background_work_always_dispatches_completion() {
    let context = gtk4::glib::MainContext::default();
    let _guard = context.acquire().unwrap();
    for mode in ["success", "error", "panic"] {
        let (send, receive) = mpsc::channel();
        in_thread(
            move || -> Result<&'static str, &'static str> {
                match mode {
                    "success" => Ok("value"),
                    "error" => Err("failure"),
                    _ => panic!("synthetic worker panic"),
                }
            },
            move |value, error| send.send((value, error)).unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = loop {
            if let Ok(result) = receive.try_recv() { break result; }
            assert!(Instant::now() < deadline, "completion was not dispatched");
            context.iteration(false);
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(result, match mode {
            "success" => (Some("value"), None),
            "error" => (None, Some("failure")),
            _ => (None, None),
        });
    }
}
