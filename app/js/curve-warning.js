import { deploymentWarning } from './wasm-facade.js';

/** Shows the deployment's curve warning, if it has one, in `#curve-warning`. */
export async function showCurveWarning() {
    const banner = document.getElementById('curve-warning');
    const warning = banner && await deploymentWarning().catch(() => null);
    if (!warning) return;
    banner.textContent = warning;
    banner.hidden = false;
}
