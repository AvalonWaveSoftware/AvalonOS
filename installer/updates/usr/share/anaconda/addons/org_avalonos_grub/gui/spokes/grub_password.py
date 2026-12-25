"""AvalonOS GRUB bootloader password GUI spoke."""

import importlib.util
from pathlib import Path

from pyanaconda import input_checking
from pyanaconda.anaconda_loggers import get_module_logger
from pyanaconda.core import constants
from pyanaconda.core.constants import ANACONDA_ENVIRON
from pyanaconda.core.i18n import CN_, _
from pyanaconda.modules.common.constants.objects import BOOTLOADER
from pyanaconda.modules.common.constants.services import STORAGE
from pyanaconda.modules.common.util import is_module_available
from pyanaconda.ui.categories.user_settings import UserSettingsCategory
from pyanaconda.ui.communication import hubQ
from pyanaconda.ui.gui.helpers import GUISpokeInputCheckHandler
from pyanaconda.ui.gui.spokes import NormalSpoke
from pyanaconda.ui.gui.utils import set_password_visibility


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

__all__ = ["GrubPasswordSpoke"]


class GrubPasswordSpoke(NormalSpoke, GUISpokeInputCheckHandler):
    """GUI spoke for configuring the mandatory GRUB2 bootloader password."""

    builderObjects = ["grubPasswordWindow"]
    mainWidgetName = "grubPasswordWindow"
    focusWidgetName = "password_entry"
    uiFile = "grub_password.glade"
    category = UserSettingsCategory
    icon = "dialog-password-symbolic"
    title = CN_("GUI|Spoke", "_GRUB Bootloader Password")

    @staticmethod
    def get_screen_id():
        return "avalonos-grub-password"

    @classmethod
    def should_run(cls, environment, data):
        if environment != ANACONDA_ENVIRON:
            return False
        return is_module_available(STORAGE)

    def __init__(self, *args):
        NormalSpoke.__init__(self, *args)
        GUISpokeInputCheckHandler.__init__(self)
        self._bootloader_module = STORAGE.get_proxy(BOOTLOADER)
        self._pending_hash = None

    def initialize(self):
        NormalSpoke.initialize(self)
        self.initialize_start()

        self._password_entry = self.builder.get_object("password_entry")
        self._password_confirmation_entry = self.builder.get_object("password_confirmation_entry")
        self._password_bar = self.builder.get_object("password_bar")
        self._password_label = self.builder.get_object("password_label")

        self._checker = input_checking.PasswordChecker(
            initial_password_content=self.password,
            initial_password_confirmation_content=self.password_confirmation,
            policy_name=GRUB_POLICY_NAME,
        )
        self.checker.username = "root"
        self.checker.secret_type = constants.SecretType.PASSWORD
        self.checker.password.changed_from_initial_state.connect(self.remove_placeholder_texts)
        self.checker.password_confirmation.changed_from_initial_state.connect(
            self.remove_placeholder_texts
        )
        self.checker.checks_done.connect(self._checks_done)

        self._empty_check = input_checking.PasswordEmptyCheck()
        self._confirm_check = input_checking.PasswordConfirmationCheck()
        self._validity_check = input_checking.PasswordValidityCheck()
        self._validity_check.result.password_score_changed.connect(self.set_password_score)
        self._validity_check.result.status_text_changed.connect(self.set_password_status)
        self._ascii_check = input_checking.PasswordASCIICheck()

        self.checker.add_check(self._empty_check)
        self.checker.add_check(self._confirm_check)
        self.checker.add_check(self._validity_check)
        self.checker.add_check(self._ascii_check)

        if self._bootloader_module.IsPasswordSet:
            msg = _("GRUB bootloader password has been set.")
            self.password_entry.set_placeholder_text(msg)
            self.password_confirmation_entry.set_placeholder_text(msg)

        self._password_bar.add_offset_value("low", 2)
        self._password_bar.add_offset_value("medium", 3)
        self._password_bar.add_offset_value("high", 4)

        hubQ.send_ready(self.__class__.__name__)
        self.initialize_done()

    def refresh(self):
        self._pending_hash = None
        if self._bootloader_module.IsPasswordSet and not self.password and not self.password_confirmation:
            msg = _("GRUB bootloader password has been set.")
            self.password_entry.set_placeholder_text(msg)
            self.password_confirmation_entry.set_placeholder_text(msg)
        self.checker.run_checks()
        self.password_entry.grab_focus()

    @property
    def status(self):
        if self._bootloader_module.IsPasswordSet:
            return _("GRUB bootloader password is set")
        return _("GRUB bootloader password is not set")

    @property
    def mandatory(self):
        return not is_noninteractive()

    @property
    def completed(self):
        return bool(self._bootloader_module.IsPasswordSet)

    def apply(self):
        if self._pending_hash:
            self._bootloader_module.SetEncryptedPassword(self._pending_hash)
            self._pending_hash = None
            self.password_entry.set_text("")
            self.password_confirmation_entry.set_text("")
            msg = _("GRUB bootloader password has been set.")
            self.password_entry.set_placeholder_text(msg)
            self.password_confirmation_entry.set_placeholder_text(msg)

        hubQ.send_ready(self.__class__.__name__)

    def _checks_done(self, error_message):
        unwaivable_check_failed = not self._confirm_check.result.success

        if not error_message:
            self.clear_info()
        elif not self.password and not self.password_confirmation:
            self.clear_info()
        elif self.checker.policy.is_strict or unwaivable_check_failed:
            self.show_warning_message(error_message)
        else:
            self.show_warning_message(
                _(constants.PASSWORD_ERROR_CONCATENATION).format(
                    error_message,
                    _(constants.PASSWORD_DONE_TWICE),
                )
            )

        self._check_spoke_exit_conditions(unwaivable_check_failed)

    def _check_spoke_exit_conditions(self, unwaivable_check_failed):
        self.waive_clicks = 0
        self.can_go_back = False
        self.needs_waiver = True

        if not self.password and not self.password_confirmation:
            self.can_go_back = True
            self.needs_waiver = False
        elif self.checker.success:
            self.can_go_back = True
            self.needs_waiver = False
        elif unwaivable_check_failed:
            self.can_go_back = False
        elif self.checker.policy.is_strict:
            if not self._validity_check.result.success:
                self.can_go_back = False
            elif not self._ascii_check.result.success:
                self.can_go_back = True
                self.needs_waiver = True
            else:
                self.can_go_back = True
                self.needs_waiver = False
        else:
            self.can_go_back = True
            self.needs_waiver = not (
                self._validity_check.result.success and self._ascii_check.result.success
            )

    def on_password_changed(self, editable, data=None):
        self.checker.password.content = self.password

    def on_password_confirmation_changed(self, editable, data=None):
        self.checker.password_confirmation.content = self.password_confirmation

    def on_password_icon_clicked(self, entry, icon_pos, event):
        set_password_visibility(entry, not entry.get_visibility())

    def on_password_entry_map(self, entry):
        set_password_visibility(entry, False)

    def on_back_clicked(self, button):
        if self.try_to_go_back():
            self._pending_hash = None
            if self.password:
                try:
                    self._pending_hash = hash_grub_password(self.password)
                except Exception as exc:  # pylint: disable=broad-except
                    log.error("AvalonOS GRUB spoke: password hashing failed: %s", exc)
                    self.show_warning_message(
                        _("Failed to hash GRUB password; please try again.")
                    )
                    return
            NormalSpoke.on_back_clicked(self, button)
        else:
            log.info("Return to hub prevented by GRUB password checking rules.")
