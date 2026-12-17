import './frame-guard.js';
import { LocalData } from './ui/local-data.js';
import { Access } from './ui/access.js';
import { Templates } from './ui/templates.js';
import { Shell, Wallet } from './ui/navigation.js';
import { Transactions } from './ui/transactions.js';
import { SigningAccount } from './ui/signing-account.js';
import { PoolControls } from './ui/pool-controls.js';
import { RecipientAccount } from './ui/recipient-account.js';
import { NotesTable } from './ui/notes-table.js';
import { Dashboard } from './ui/dashboard.js';
import { updateLastVisit, registerServiceWorker } from './ui/push-notifications.js';
import { isolationReady } from './service-worker.js';
import { getConnectedAddress } from './wallet.js';
import { rememberedNoteOwner } from './account-session.js';
import { localStoreExists } from './wasm-facade.js';
import { showCurveWarning } from './curve-warning.js';

document.addEventListener('DOMContentLoaded', async () => {
    Templates.init();
    Shell.init();
    LocalData.init();
    Wallet.init();
    Access.init();
    Transactions.init();
    PoolControls.init();
    SigningAccount.init();
    RecipientAccount.init();
    NotesTable.init();
    Dashboard.init();

    updateLastVisit();
    registerServiceWorker();
    // Before the reconnect below can open storage: a page that sw.js is about
    // to take over reloads once to become cross-origin isolated.
    await isolationReady();
    void showCurveWarning();

    // Reconnect on load only to an owner the user connected before. Without
    // one, connecting would take Varial's active account as the owner, and
    // that may be an account last used to sign; wait for the user to connect.
    // Without a local store there is nothing to unlock, so setting one up
    // also waits for the user's click.
    if (rememberedNoteOwner() && await getConnectedAddress() && await localStoreExists().catch(() => false)) {
        await Wallet.connect({ auto: true }).catch(() => {});
    }
    // After the wallet reconnects, so the unlock can finish connecting it.
    await LocalData.resumeAfterImport();
});
