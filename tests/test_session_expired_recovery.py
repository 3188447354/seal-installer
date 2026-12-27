import unittest
from unittest import mock

from seal_installer import orchestration
from seal_installer.vendor.baristore.apple import portal as portal_mod


class FakeVault:
    def __init__(self):
        self.deleted = []

    def delete(self, name):
        self.deleted.append(name)
        return True


class FakeTeam:
    id = "TEAM123456"
    name = "Test"
    kind = "Individual"
    free = True


class SessionExpiredRecoveryTests(unittest.TestCase):
    def _ctx(self):
        ctx = orchestration.Context(
            config=None, callbacks=orchestration.Callbacks(),
            vault=FakeVault(), mode="install",
            target_email="a@example.com")
        ctx.email = "a@example.com"
        ctx.gs = object()
        ctx.account = object()
        return ctx

    def test_1100_refreshes_token_and_retries(self):
        orch = orchestration.VendorCore.__new__(
            orchestration.VendorCore)
        orch._shared = {}
        ctx = self._ctx()
        portal = mock.Mock()
        portal.teams.side_effect = [
            portal_mod.SessionEnded("expired", 1100), [FakeTeam()]]
        with mock.patch(
                "seal_installer.vendor.baristore.apple.gsa.app_token"
        ) as refresh, mock.patch.object(
                orchestration.VendorCore, "_save_session",
                lambda self, c: None), mock.patch.object(
                orchestration.VendorCore, "_registry",
                lambda self, c: mock.Mock(
                    get=lambda email: {"team_id": "TEAM123456"})):
            team = orch._select_team(ctx, portal)
        self.assertEqual(team.id, "TEAM123456")
        refresh.assert_called_once()

    def test_1100_still_dead_clears_session_and_says_relogin(self):
        orch = orchestration.VendorCore.__new__(
            orchestration.VendorCore)
        orch._shared = {"account": object()}
        ctx = self._ctx()
        portal = mock.Mock()
        portal.teams.side_effect = portal_mod.SessionEnded("expired", 1100)
        with mock.patch(
                "seal_installer.vendor.baristore.apple.gsa.app_token",
                side_effect=RuntimeError("dead")):
            with self.assertRaises(orchestration.StepError) as caught:
                orch._select_team(ctx, portal)
        self.assertIn("重新登录", str(caught.exception))
        self.assertTrue(ctx.vault.deleted)
        self.assertEqual(orch._shared, {})


if __name__ == "__main__":
    unittest.main()
