'use strict';

/**
 * Nyilvános (NEM érzékeny) konfiguráció.
 * IDE SOHA NE ÍRJ JELSZÓT VAGY GITHUB TOKENT!
 * A token kizárólag az admin böngészőjében kerül megadásra belépéskor.
 */
export const CONFIG = Object.freeze({
    githubOwner: 'PexoHUN',
    githubRepo: 'abel-radar',
    githubBranch: 'main',
    dataPath: 'data.json',
    fallbackToLocalData: true,
    sessionTimeoutMinutes: 15
});

const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
const BRANCH_RE = /^[A-Za-z0-9._/-]{1,100}$/;
const PATH_RE = /^[A-Za-z0-9._/-]{1,200}$/;

export function isGitHubConfigured(cfg = CONFIG) {
    if (!cfg || typeof cfg !== 'object') return false;
    const { githubOwner, githubRepo, githubBranch, dataPath } = cfg;
    if (
        typeof githubOwner !== 'string' ||
        typeof githubRepo !== 'string' ||
        typeof githubBranch !== 'string' ||
        typeof dataPath !== 'string'
    ) {
        return false;
    }
    if (
        githubOwner === 'YOUR_GITHUB_USERNAME' ||
        githubRepo === 'YOUR_GITHUB_REPO'
    ) {
        return false;
    }
    if (dataPath.includes('..') || dataPath.startsWith('/') || githubBranch.includes('..')) {
        return false;
    }
    return (
        OWNER_RE.test(githubOwner) &&
        REPO_RE.test(githubRepo) &&
        BRANCH_RE.test(githubBranch) &&
        PATH_RE.test(dataPath)
    );
}
