package app.piry.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class RouteTest {
    private val key = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567-ABCD-EFGH-IJKL-MNOP-QRST"
    private val open = listOf(
        Route.Vault, Route.Item("i1"), Route.Edit("i1", "login"), Route.Edit(null, "card"),
        Route.Settings, Route.TurnOnSync, Route.RecoveryKey(key, afterSync = false),
    )

    @Test fun lockingUnderAnyOpenScreenShowsTheLockScreen() {
        for (r in open) assertEquals(r.toString(), Route.Locked, r.reconcile(VaultState.Locked))
    }

    @Test fun erasingFromAnyScreenShowsWelcome() {
        for (r in open + listOf(Route.Locked, Route.Recover)) assertEquals(Route.Welcome, r.reconcile(VaultState.None))
    }

    @Test fun unlockingOrSigningInOpensTheVaultList() {
        for (r in listOf(Route.Locked, Route.Recover, Route.Welcome, Route.SignIn)) {
            assertEquals(Route.Vault, r.reconcile(VaultState.Open))
        }
    }

    @Test fun aScreenStaysWhileItsVaultStateHolds() {
        for (r in open) assertEquals(r, r.reconcile(VaultState.Open))
        assertEquals(Route.Recover, Route.Recover.reconcile(VaultState.Locked))
        assertEquals(Route.SignIn, Route.SignIn.reconcile(VaultState.None))
    }

    @Test fun backWalksUpToTheVaultListThenLeaves() {
        assertEquals(Route.Item("i1"), Route.Edit("i1", "login").parent)
        assertEquals(Route.Vault, Route.Edit(null, "login").parent)
        assertEquals(Route.Settings, Route.TurnOnSync.parent)
        assertEquals(Route.Vault, Route.Settings.parent)
        assertEquals(Route.Locked, Route.Recover.parent)
        assertEquals(Route.Welcome, Route.SignIn.parent)
        for (r in listOf(Route.Vault, Route.Locked, Route.Welcome, Route.RecoveryKey(key, true))) assertNull(r.parent)
    }

    @Test fun theRecoveryKeyNeverReachesALogLine() {
        assertFalse(Route.RecoveryKey(key, afterSync = true).toString().contains("ABCD"))
    }
}
