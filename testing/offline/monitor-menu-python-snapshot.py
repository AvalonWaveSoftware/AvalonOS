#!/usr/bin/env python3
"""Construct the original GTK3 menu with recording widgets, then inspect it."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import sys
import types

root = Path(__file__).resolve().parents[2]

class Widget:
    def __init__(self, *args, **kwargs):
        self.children = []
        self.text = kwargs.get("label", "")
        self.classes = []
        self.handlers = {}
    def connect(self, name, callback, *args): self.handlers[name] = (callback, args)
    def get_style_context(self): return self
    def add_class(self, name): self.classes.append(name)
    def add(self, child): self.children.append(child)
    def pack_start(self, child, *_): self.children.append(child)
    def pack_end(self, child, *_): self.children.append(child)
    def get_children(self): return list(self.children)
    def remove(self, child): self.children.remove(child)
    def set_text(self, text): self.text = text
    def get_text(self): return self.text
    def __getattr__(self, name):
        if name.startswith("set_") or name == "show_all": return lambda *args, **kwargs: None
        raise AttributeError(name)

class Store:
    def __init__(self, *_): self.values = []
    def append(self, value): self.values.append(value[0])
    def get_iter_first(self): return 0 if self.values else None
    def get_value(self, index, _): return self.values[index]
    def iter_next(self, index): return index + 1 if index + 1 < len(self.values) else None

class Combo(Widget):
    @classmethod
    def new_with_model(cls, store):
        obj = cls(); obj.store = store; return obj
    def add_attribute(self, *_): pass
    def set_active(self, value): self.active = value

class Gtk(types.SimpleNamespace):
    Window = Label = Box = ScrolledWindow = Entry = Button = CellRendererText = Widget
    ListStore = Store
    ComboBox = Combo
    WindowType = types.SimpleNamespace(TOPLEVEL=0)
    Orientation = types.SimpleNamespace(VERTICAL=0, HORIZONTAL=1)
    PolicyType = types.SimpleNamespace(NEVER=0, AUTOMATIC=1)

gi = types.ModuleType("gi"); gi.require_version = lambda *_: None
repo = types.ModuleType("gi.repository")
repo.Gtk = Gtk(); repo.Gdk = types.SimpleNamespace(); repo.GLib = types.SimpleNamespace()
repo.Pango = types.SimpleNamespace(EllipsizeMode=types.SimpleNamespace(END=0))
gi.repository = repo
sys.modules["gi"] = gi; sys.modules["gi.repository"] = repo
os.environ["XDG_RUNTIME_DIR"] = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"
os.environ["AVALONOS_TEST_HOOKS"] = "1"
os.environ["AVALONOS_PALETTE_ENV"] = str(root / "overlay/usr/share/AvalonOS/palette.env")
path = root / "overlay/usr/share/AvalonOS/monitor-menu"
loader = importlib.machinery.SourceFileLoader("old_monitor_menu", str(path))
spec = importlib.util.spec_from_loader(loader.name, loader)
menu = importlib.util.module_from_spec(spec); loader.exec_module(menu)
with open(sys.argv[1], encoding="utf-8") as stream:
    fixture = stream.read()
# Exercise query_outputs as the menu does, including its empty-output and JSON
# diagnostics. Refresh catches LayoutError and renders it in the error label.
query_outputs = menu.layout.query_outputs
menu.layout.query_outputs = lambda: query_outputs(lambda _argv, _timeout: (0, fixture, ""))
window = menu.MonitorMenu()
outputs = window.outputs
blocks = []
for out, block in zip(outputs, window.body.children):
    head, desc = block.children[:2]
    result = {"name": head.children[0].text, "description": desc.text,
              "power": head.children[1].text, "enabled": out["enabled"],
              "title_classes": head.children[0].classes}
    if out["enabled"]:
        mode, scale, rotation = [row.children[1] for row in block.children[2:5]]
        position = block.children[5].children[1]
        result.update(modes=mode.store.values, mode_index=mode.active,
                      scales=scale.store.values, scale_index=scale.active,
                      rotations=rotation.store.values, rotation_index=rotation.active,
                      x=position.children[0].text, y=position.children[2].text,
                      sections=[row.children[0].text for row in block.children[2:]],
                      position_buttons=[position.children[3].text, position.children[4].text])
    blocks.append(result)
save = window.body.children[-1]
print(json.dumps({"blocks": blocks, "empty": not outputs, "profile": save.children[0].text, "save_label": save.children[1].text, "error": window.err.text}, sort_keys=True))
