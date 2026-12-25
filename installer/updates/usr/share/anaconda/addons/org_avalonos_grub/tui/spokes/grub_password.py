"""AvalonOS GRUB bootloader password TUI spoke."""

import importlib.util
from pathlib import Path

from simpleline.render.widgets import TextWidget

from pyanaconda.anaconda_loggers import get_module_logger
from pyanaconda.core.constants import ANACONDA_ENVIRON
from pyanaconda.core.i18n import N_, _
from pyanaconda.modules.common.constants.objects import BOOTLOADER
from pyanaconda.modules.common.constants.services import STORAGE
from pyanaconda.modules.common.util import is_module_available
from pyanaconda.ui.categories.user_settings import UserSettingsCategory
from pyanaconda.ui.tui.spokes import NormalTUISpoke
from pyanaconda.ui.tui.tuiobject import PasswordDialog


def _load_grub_hash():
    helper_path = Path(__file__).resolve().parents[2] / "grub_hash.py"
    spec = importlib.util.spec_from_file_location("_avalonos_grub_hash", helper_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_grub_hash = _load_grub_hash()
GRUB_POLICY_NAME = _grub_hash.GRUB_POLICY_NAME
hash_grub_password = _grub_hash.hash_grub_password
is_noninteractive = _grub_hash.is_noninteractive

log = get_module_logger(__name__)

__all__ = ["GrubPasswordTUISpoke"]


class GrubPasswordTUISpoke(NormalTUISpoke):
    """Text-mode spoke for configuring the mandatory GRUB2 bootloader password."""

    category = UserSettingsCategory

    @staticmethod
    def get_screen_id():
        return "avalonos-grub-password"

    @classmethod
    def should_run(cls, environment, data):
        if environment != ANACONDA_ENVIRON:
            return False
        return is_module_available(STORAGE)

    def __init__(self, data, storage, payload):
        NormalTUISpoke.__init__(self, data, storage, payload)
        self.initialize_start()
        self.title = N_("GRUB bootloader password")
        self.input_required = False
        self._password = None
        self._bootloader_module = STORAGE.get_proxy(BOOTLOADER)
        self.initialize_done()

    @property
    def completed(self):
        return bool(self._bootloader_module.IsPasswordSet)

    @property
    def showable(self):
        return not is_noninteractive()

    @property
    def mandatory(self):
        return not is_noninteractive()

    @property
    def status(self):
        if self._bootloader_module.IsPasswordSet:
            return _("GRUB bootloader password is set")
        return _("GRUB bootloader password is not set")

    def refresh(self, args=None):
        NormalTUISpoke.refresh(self, args)
        msg = _(
            "Please choose a GRUB bootloader password (at least 14 characters). "
            "You will have to type it twice."
        )
        self.window.add_with_separator(TextWidget(msg))

    def show_all(self):
        super().show_all()
        password_dialog = PasswordDialog(
            title=_("GRUB Password"),
            policy_name=GRUB_POLICY_NAME,
            process_func=hash_grub_password,
        )
        password_dialog.no_separator = True
        password_dialog.username = "root"
        try:
            self._password = password_dialog.run()
        except Exception as exc:  # pylint: disable=broad-except
            log.error("AvalonOS GRUB TUI spoke: password hashing failed: %s", exc)
            self._password = None

        if self._password is None:
            self.redraw()
            return

        self.apply()
        self.close()

    def apply(self):
        if self._password:
            self._bootloader_module.SetEncryptedPassword(self._password)
            self._password = None
