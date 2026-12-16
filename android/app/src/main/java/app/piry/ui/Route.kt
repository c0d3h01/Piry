package app.piry.ui

/** What the device holds: no vault yet, a locked vault, or an open one. */
enum class VaultState { None, Locked, Open }

/**
 * Every screen, with the data it needs. Each route belongs to one [VaultState]; when the
 * vault changes state under a screen (auto-lock, screen off, erase), [reconcile] moves to
 * that state's home screen, so a screen of an open vault can never show while it is locked.
 */
sealed interface Route {
    /** The vault state this screen works in. */
    val state: VaultState

    /** Where Back goes. Null leaves the app. */
    val parent: Route? get() = null

    data object Welcome : Route { override val state = VaultState.None }
    data object SignIn : Route {
        override val state = VaultState.None
        override val parent = Welcome
    }

    data object Locked : Route { override val state = VaultState.Locked }
    data object Recover : Route {
        override val state = VaultState.Locked
        override val parent = Locked
    }

    /** Shown once after creating a vault or a sync account. Back cannot skip it. */
    data class RecoveryKey(val key: String, val afterSync: Boolean) : Route {
        override val state = VaultState.Open
        override fun toString() = "RecoveryKey(afterSync=$afterSync)"
    }

    data object Vault : Route { override val state = VaultState.Open }
    data class Item(val id: String) : Route {
        override val state = VaultState.Open
        override val parent = Vault
    }

    /** `id` is null for a new item of type `kind`. */
    data class Edit(val id: String?, val kind: String) : Route {
        override val state = VaultState.Open
        override val parent = id?.let(::Item) ?: Vault
    }

    data object Settings : Route {
        override val state = VaultState.Open
        override val parent = Vault
    }

    data object TurnOnSync : Route {
        override val state = VaultState.Open
        override val parent = Settings
    }

    companion object {
        /** The screen each vault state opens on. */
        fun home(state: VaultState): Route = when (state) {
            VaultState.None -> Welcome
            VaultState.Locked -> Locked
            VaultState.Open -> Vault
        }
    }
}

/** This route if it belongs to `state`, else that state's home screen. */
fun Route.reconcile(state: VaultState): Route = if (this.state == state) this else Route.home(state)
