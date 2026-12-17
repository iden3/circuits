// Curve registry for host-side reference code. Curves are cached per name and
// built with singleThread so no worker threads keep the process alive.
const { getCurveFromName } = require("ffjavascript");

const SUPPORTED = ["bn128", "bls12381"];
const cache = new Map();

function getCurve(curveName) {
    if (!SUPPORTED.includes(curveName)) {
        throw new Error(`Unsupported curve: ${curveName}`);
    }
    if (!cache.has(curveName)) {
        cache.set(curveName, getCurveFromName(curveName, true));
    }
    return cache.get(curveName);
}

async function terminateCurves() {
    const curves = await Promise.all(cache.values());
    cache.clear();
    for (const c of curves) {
        if (c.terminate) await c.terminate();
    }
}

module.exports = { getCurve, terminateCurves };
