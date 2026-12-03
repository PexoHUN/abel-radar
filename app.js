'use strict';

import { CONFIG, isGitHubConfigured } from './config.js';
import {
    MAX_NOTE_LENGTH,
    MONTH_NAMES,
    base64ToUtf8,
    calculateStats,
    cloneRadarData,
    createEmptyRadarData,
    formatDateKey,
    isSecureOrigin,
    isWeekend,
    looksLikeGitHubToken,
    parseAndValidateJsonText,
    parseDateKey,
    sanitizeNote,
    serializeRadarData,
    utf8ToBase64
} from './radar-core.js';
import {
    MIN_PASSPHRASE_LENGTH,
    clearVault,
    getRemainingAttempts,
    hasVault,
    saveEncryptedToken,
    unlockEncryptedToken
} from './crypto-vault.js';

const GITHUB_API_BASE = 'https://api.github.com';
const GITHUB_RAW_BASE = 'https://raw.githubusercontent.com';
const GITHUB_API_VERSION = '2022-11-28';
const CONFIRM_DELETE_WORD = 'TÖRLÉS';
const PUBLIC_CACHE_KEY = 'abel_radar_pub_cache_v1';
const AUTO_REFRESH_MIN_GAP_MS = 10000;

// Zárt belső állapot (ES modul scope — window-on nulla globális változó)
let radarData = createEmptyRadarData();
let authToken = null; // KIZÁRÓLAG RAM-ban létezik aktív admin munkamenet alatt
let currentFileSha = null;
let lastFetchTimestamp = 0;
let isBusy = false;
let isFramedBlocked = false;

let viewDate = new Date();
viewDate.setDate(1);
let selectedDateKey = formatDateKey(new Date());

let editingDateKey = null;
let editingStatus = 'absent';
let toastTimer = null;

// Inaktivitási időzítő (automatikus zárolás)
const sessionDurationSec = Math.max(1, Number(CONFIG.sessionTimeoutMinutes) || 15) * 60;
let sessionSecondsLeft = sessionDurationSec;
let sessionIntervalId = null;

// DOM elemek gyűjtése
const el = {
    securityAlertBanner: document.getElementById('securityAlertBanner'),
    securityAlertText: document.getElementById('securityAlertText'),

    syncBadge: document.getElementById('syncBadge'),
    syncDot: document.getElementById('syncDot'),
    syncLabel: document.getElementById('syncLabel'),
    btnRefresh: document.getElementById('btnRefresh'),
    refreshIcon: document.getElementById('refreshIcon'),
    btnAdminAuth: document.getElementById('btnAdminAuth'),
    authIcon: document.getElementById('authIcon'),
    authLabel: document.getElementById('authLabel'),

    statusBanner: document.getElementById('statusBanner'),
    statusEmoji: document.getElementById('statusEmoji'),
    statusPill: document.getElementById('statusPill'),
    statusPillText: document.getElementById('statusPillText'),
    statusTitle: document.getElementById('statusTitle'),
    statusNote: document.getElementById('statusNote'),
    todayDateDisplay: document.getElementById('todayDateDisplay'),

    adminBar: document.getElementById('adminBar'),
    sessionTimerBadge: document.getElementById('sessionTimerBadge'),
    btnLogoutBar: document.getElementById('btnLogoutBar'),
    btnTodayAbsent: document.getElementById('btnTodayAbsent'),
    btnTodayPresent: document.getElementById('btnTodayPresent'),
    btnTodayClear: document.getElementById('btnTodayClear'),
    btnOpenClearAll: document.getElementById('btnOpenClearAll'),

    cardCurrentStreak: document.getElementById('cardCurrentStreak'),
    valCurrentStreak: document.getElementById('valCurrentStreak'),
    subCurrentStreak: document.getElementById('subCurrentStreak'),
    valRecordStreak: document.getElementById('valRecordStreak'),
    valTotalAbsent: document.getElementById('valTotalAbsent'),
    valAttendanceRate: document.getElementById('valAttendanceRate'),
    subAttendanceRate: document.getElementById('subAttendanceRate'),

    calendarTitle: document.getElementById('calendarTitle'),
    btnPrevMonth: document.getElementById('btnPrevMonth'),
    btnTodayMonth: document.getElementById('btnTodayMonth'),
    btnNextMonth: document.getElementById('btnNextMonth'),
    calendarGrid: document.getElementById('calendarGrid'),
    detailDate: document.getElementById('detailDate'),
    detailText: document.getElementById('detailText'),

    historyCount: document.getElementById('historyCount'),
    historyList: document.getElementById('historyList'),
    footerSyncInfo: document.getElementById('footerSyncInfo'),

    loginModal: document.getElementById('loginModal'),
    loginHttpsWarning: document.getElementById('loginHttpsWarning'),
    vaultUnlockSection: document.getElementById('vaultUnlockSection'),
    vaultUnlockForm: document.getElementById('vaultUnlockForm'),
    inputVaultUnlockPass: document.getElementById('inputVaultUnlockPass'),
    vaultUnlockError: document.getElementById('vaultUnlockError'),
    btnSwitchToPatMode: document.getElementById('btnSwitchToPatMode'),
    btnDeleteVault: document.getElementById('btnDeleteVault'),
    btnCancelVaultUnlock: document.getElementById('btnCancelVaultUnlock'),
    btnSubmitVaultUnlock: document.getElementById('btnSubmitVaultUnlock'),

    patLoginSection: document.getElementById('patLoginSection'),
    loginForm: document.getElementById('loginForm'),
    inputAdminToken: document.getElementById('inputAdminToken'),
    chkSaveVault: document.getElementById('chkSaveVault'),
    vaultCreateFields: document.getElementById('vaultCreateFields'),
    inputNewVaultPass: document.getElementById('inputNewVaultPass'),
    inputNewVaultPassConfirm: document.getElementById('inputNewVaultPassConfirm'),
    loginErrorText: document.getElementById('loginErrorText'),
    backToVaultRow: document.getElementById('backToVaultRow'),
    btnSwitchToVaultMode: document.getElementById('btnSwitchToVaultMode'),
    btnCancelLogin: document.getElementById('btnCancelLogin'),
    btnSubmitLogin: document.getElementById('btnSubmitLogin'),

    editDayModal: document.getElementById('editDayModal'),
    editModalDate: document.getElementById('editModalDate'),
    optAbsent: document.getElementById('optAbsent'),
    optPresent: document.getElementById('optPresent'),
    optClear: document.getElementById('optClear'),
    editNoteWrapper: document.getElementById('editNoteWrapper'),
    inputDayNote: document.getElementById('inputDayNote'),
    noteCharCount: document.getElementById('noteCharCount'),
    excuseChips: document.getElementById('excuseChips'),
    btnCancelEdit: document.getElementById('btnCancelEdit'),
    btnSaveEdit: document.getElementById('btnSaveEdit'),

    confirmClearModal: document.getElementById('confirmClearModal'),
    inputConfirmClearWord: document.getElementById('inputConfirmClearWord'),
    btnCancelClearAll: document.getElementById('btnCancelClearAll'),
    btnConfirmClearAll: document.getElementById('btnConfirmClearAll'),

    toast: document.getElementById('toast')
};

/* =========================================================
   BIZTONSÁGI SEGÉDFÜGGVÉNYEK
   ========================================================= */
function isAuthenticated() {
    return typeof authToken === 'string' && authToken.length >= 20 && !isFramedBlocked;
}

function getVaultContextBinding() {
    return `${window.location.origin}|${CONFIG.githubOwner}/${CONFIG.githubRepo}`;
}

function buildGitHubHeaders(token = null) {
    const headers = {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': GITHUB_API_VERSION
    };
    if (token) {
        headers.Authorization = `Bearer ${token}`;
    }
    return headers;
}

function buildRepoApiUrl() {
    const owner = encodeURIComponent(CONFIG.githubOwner);
    const repo = encodeURIComponent(CONFIG.githubRepo);
    return `${GITHUB_API_BASE}/repos/${owner}/${repo}`;
}

function buildContentsApiUrl(includeRef = true) {
    const encodedPath = CONFIG.dataPath
        .split('/')
        .map((seg) => encodeURIComponent(seg))
        .join('/');
    const base = `${buildRepoApiUrl()}/contents/${encodedPath}`;
    return includeRef
        ? `${base}?ref=${encodeURIComponent(CONFIG.githubBranch)}`
        : base;
}

function buildRawDataUrl() {
    const owner = encodeURIComponent(CONFIG.githubOwner);
    const repo = encodeURIComponent(CONFIG.githubRepo);
    const branch = CONFIG.githubBranch.split('/').map(encodeURIComponent).join('/');
    const encodedPath = CONFIG.dataPath.split('/').map(encodeURIComponent).join('/');
    return `${GITHUB_RAW_BASE}/${owner}/${repo}/${branch}/${encodedPath}`;
}

function checkRuntimeSecurityGuards() {
    // 1. Clickjacking védelem (iframe észlelése)
    try {
        if (window.self !== window.top) {
            isFramedBlocked = true;
            el.securityAlertText.textContent =
                'Biztonsági figyelmeztetés: az oldal beágyazott keretben (iframe) fut. Az admin funkciók clickjacking elleni védelem miatt letiltva.';
            el.securityAlertBanner.classList.remove('hidden');
            el.btnAdminAuth.disabled = true;
            return;
        }
    } catch (_) {
        // Cross-origin iframe elérés blokkolva -> biztosan keretben fut!
        isFramedBlocked = true;
        el.securityAlertText.textContent =
            'Biztonsági figyelmeztetés: külső keretbe ágyazás észlelve. Az admin mód letiltva.';
        el.securityAlertBanner.classList.remove('hidden');
        el.btnAdminAuth.disabled = true;
        return;
    }

    // 2. HTTPS figyelmeztetés nem biztonságos hálózaton
    if (!isSecureOrigin(window.location)) {
        el.securityAlertText.textContent =
            'Nem biztonságos (HTTP) kapcsolat észlelve. Az admin bejelentkezés csak HTTPS kapcsolaton engedélyezett.';
        el.securityAlertBanner.classList.remove('hidden');
    }
}

/* =========================================================
   UI ÁLLAPOTOK ÉS MUNKAMENET-IDŐZÍTŐ
   ========================================================= */
function showToast(message, isError = false) {
    el.toast.textContent = message;
    el.toast.classList.remove('toast-cyan', 'toast-pink', 'toast-hidden');
    el.toast.classList.add(isError ? 'toast-pink' : 'toast-cyan');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
        el.toast.classList.add('toast-hidden');
    }, 3600);
}

function setSyncState(state, label) {
    el.syncLabel.textContent = label;
    el.syncBadge.classList.remove('sync-ok', 'sync-loading', 'sync-error');
    if (state === 'ok') {
        el.syncBadge.classList.add('sync-ok');
    } else if (state === 'loading') {
        el.syncBadge.classList.add('sync-loading');
    } else {
        el.syncBadge.classList.add('sync-error');
    }
}

function openModal(modalEl) {
    modalEl.classList.remove('hidden');
}

function closeModal(modalEl) {
    modalEl.classList.add('hidden');
}

function formatTimerDisplay(totalSeconds) {
    const mins = Math.floor(totalSeconds / 60);
    const secs = totalSeconds % 60;
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

function stopSessionTimer() {
    if (sessionIntervalId !== null) {
        clearInterval(sessionIntervalId);
        sessionIntervalId = null;
    }
}

function resetSessionActivity() {
    if (!isAuthenticated()) return;
    sessionSecondsLeft = sessionDurationSec;
    el.sessionTimerBadge.textContent = formatTimerDisplay(sessionSecondsLeft);
}

function startSessionTimer() {
    stopSessionTimer();
    sessionSecondsLeft = sessionDurationSec;
    el.sessionTimerBadge.textContent = formatTimerDisplay(sessionSecondsLeft);

    sessionIntervalId = setInterval(() => {
        if (!isAuthenticated()) {
            stopSessionTimer();
            return;
        }
        sessionSecondsLeft--;
        el.sessionTimerBadge.textContent = formatTimerDisplay(Math.max(0, sessionSecondsLeft));
        if (sessionSecondsLeft <= 0) {
            performLogout('⏱️ Inaktivitás miatt az admin munkamenet automatikusan zárolódott.');
        }
    }, 1000);
}

function clearSensitiveInputs() {
    el.inputAdminToken.value = '';
    el.inputNewVaultPass.value = '';
    el.inputNewVaultPassConfirm.value = '';
    el.inputVaultUnlockPass.value = '';
}

function setAuthenticatedSession(token) {
    authToken = token;
    startSessionTimer();
    renderAdminUI();
}

function performLogout(customMessage = '🔒 Kijelentkeztél — a token törlődött a memóriából.') {
    authToken = null;
    currentFileSha = null;
    stopSessionTimer();
    clearSensitiveInputs();
    closeModal(el.editDayModal);
    closeModal(el.confirmClearModal);
    renderAdminUI();
    showToast(customMessage);
}

/* =========================================================
   ADATOK BETÖLTÉSE ÉS MENTÉSE (GITHUB API + STATIKUS FALLBACK)
   ========================================================= */
async function fetchViaGitHubApi(token) {
    const res = await fetch(buildContentsApiUrl(true), {
        method: 'GET',
        cache: 'no-store',
        headers: buildGitHubHeaders(token)
    });

    if (res.status === 404) {
        currentFileSha = null;
        return createEmptyRadarData();
    }
    if (res.status === 401 || res.status === 403) {
        const err = new Error('Érvénytelen vagy lejárt GitHub token.');
        err.authFailed = true;
        throw err;
    }
    if (!res.ok) {
        throw new Error(`GitHub API hiba (HTTP ${res.status})`);
    }

    const payload = await res.json();
    if (!payload || typeof payload.content !== 'string' || typeof payload.sha !== 'string') {
        throw new Error('Váratlan válasz a GitHub Contents API-tól.');
    }

    currentFileSha = payload.sha;
    const decodedText = base64ToUtf8(payload.content);
    return parseAndValidateJsonText(decodedText);
}

function readPublicCache() {
    try {
        const raw = window.sessionStorage.getItem(PUBLIC_CACHE_KEY);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        if (
            parsed &&
            typeof parsed.etag === 'string' &&
            typeof parsed.text === 'string'
        ) {
            return parsed;
        }
    } catch (_) {
        // sessionStorage nem elérhető vagy sérült
    }
    return null;
}

function writePublicCache(etag, text) {
    if (!etag || typeof text !== 'string') return;
    try {
        window.sessionStorage.setItem(PUBLIC_CACHE_KEY, JSON.stringify({ etag, text }));
    } catch (_) {
        // Nem kritikus, ha a böngésző tiltja a sessionStorage-t
    }
}

async function fetchPublicData() {
    const configured = isGitHubConfigured(CONFIG);

    if (configured) {
        // 1. Elsődleges: élő GitHub Contents API ETag feltételes kéréssel (azonnali frissítés, 304 = 0 kvóta!)
        try {
            const cached = readPublicCache();
            const headers = {
                Accept: 'application/vnd.github.raw+json',
                'X-GitHub-Api-Version': GITHUB_API_VERSION
            };
            if (cached && cached.etag) {
                headers['If-None-Match'] = cached.etag;
            }

            const apiRes = await fetch(buildContentsApiUrl(true), {
                method: 'GET',
                cache: 'no-store',
                headers
            });

            if (apiRes.status === 304 && cached) {
                return {
                    data: parseAndValidateJsonText(cached.text),
                    sourceLabel: 'GitHub élő szinkron'
                };
            }

            if (apiRes.ok) {
                const text = await apiRes.text();
                const validated = parseAndValidateJsonText(text);
                const etag = apiRes.headers.get('ETag');
                if (etag) {
                    writePublicCache(etag, text);
                }
                return {
                    data: validated,
                    sourceLabel: 'GitHub élő szinkron'
                };
            }

            if (apiRes.status === 404) {
                return {
                    data: createEmptyRadarData(),
                    sourceLabel: 'GitHub élő szinkron'
                };
            }
        } catch (_) {
            // Hálózati hiba vagy kvóta-limit esetén fallback a raw CDN-re
        }

        // 2. Másodlagos fallback: raw.githubusercontent.com (magas forgalom esetén)
        try {
            const rawUrl = `${buildRawDataUrl()}?t=${Date.now()}`;
            const res = await fetch(rawUrl, {
                method: 'GET',
                cache: 'no-store'
            });
            if (res.ok) {
                const text = await res.text();
                return {
                    data: parseAndValidateJsonText(text),
                    sourceLabel: 'GitHub CDN szinkron'
                };
            }
        } catch (_) {
            // Hálózati hiba esetén lent fallback lokális data.json-ra
        }
    }

    if (CONFIG.fallbackToLocalData) {
        const localRes = await fetch(`./data.json?t=${Date.now()}`, {
            method: 'GET',
            cache: 'no-store',
            credentials: 'same-origin'
        });
        if (!localRes.ok) {
            throw new Error(`Helyi adatfájl nem elérhető (HTTP ${localRes.status})`);
        }
        const text = await localRes.text();
        return {
            data: parseAndValidateJsonText(text),
            sourceLabel: configured ? 'Helyi fallback' : 'Helyi előnézet (config.js nincs bekötve)'
        };
    }

    throw new Error('Nem sikerült betölteni az adatokat a GitHub repóból.');
}

async function fetchRadarData(showFeedback = false) {
    el.refreshIcon.classList.add('is-spinning');
    setSyncState('loading', 'Frissítés...');
    lastFetchTimestamp = Date.now();

    try {
        let sourceLabel = 'GitHub API (Admin)';
        if (isAuthenticated() && isGitHubConfigured(CONFIG)) {
            radarData = await fetchViaGitHubApi(authToken);
        } else {
            const result = await fetchPublicData();
            radarData = result.data;
            sourceLabel = result.sourceLabel;
        }

        setSyncState('ok', 'Szinkronizálva');
        el.footerSyncInfo.textContent = `${sourceLabel} • ${new Date().toLocaleTimeString('hu-HU')}`;

        if (showFeedback) {
            showToast('🔄 Adatok frissítve.');
        }
    } catch (err) {
        if (err && err.authFailed) {
            performLogout('❌ A GitHub token lejárt vagy visszavonták — újra be kell jelentkezni.');
        }
        setSyncState('error', 'Hiba');
        el.footerSyncInfo.textContent = 'Nem sikerült betölteni az adatokat';
        if (showFeedback) {
            showToast(`❌ Betöltési hiba: ${err.message}`, true);
        }
    } finally {
        el.refreshIcon.classList.remove('is-spinning');
        renderAll();
    }
}

async function verifyTokenAgainstGitHub(token) {
    if (!isSecureOrigin(window.location)) {
        throw new Error('Biztonsági okból az admin belépés csak HTTPS kapcsolaton engedélyezett.');
    }
    if (!isGitHubConfigured(CONFIG)) {
        throw new Error('A config.js fájlban még nincs beállítva a saját GitHub felhasználónév és repó.');
    }
    if (!looksLikeGitHubToken(token)) {
        throw new Error('Érvénytelen GitHub token formátum.');
    }

    const res = await fetch(buildRepoApiUrl(), {
        method: 'GET',
        cache: 'no-store',
        headers: buildGitHubHeaders(token)
    });

    if (res.status === 401) {
        throw new Error('Hibás vagy lejárt GitHub token.');
    }
    if (res.status === 403 || res.status === 404) {
        throw new Error('A tokennek nincs hozzáférése a konfigurált repóhoz.');
    }
    if (!res.ok) {
        throw new Error(`GitHub hitelesítési hiba (HTTP ${res.status}).`);
    }

    const repoMeta = await res.json();
    const expectedFullName = `${CONFIG.githubOwner}/${CONFIG.githubRepo}`.toLowerCase();
    if (!repoMeta || typeof repoMeta.full_name !== 'string' || repoMeta.full_name.toLowerCase() !== expectedFullName) {
        throw new Error('A repó azonosítója nem egyezik a konfigurációval.');
    }
    if (!repoMeta.permissions || repoMeta.permissions.push !== true) {
        throw new Error('A token csak olvasási joggal rendelkezik — Contents: Read & Write jog szükséges.');
    }

    return true;
}

async function saveRadarData(nextData, successMessage, commitSummary) {
    if (isBusy) return;
    if (!isAuthenticated()) {
        showToast('❌ A mentéshez érvényes admin hitelesítés szükséges.', true);
        return;
    }
    if (!isSecureOrigin(window.location)) {
        performLogout('❌ Nem biztonságos kapcsolat — munkamenet lezárva.');
        return;
    }
    if (!isGitHubConfigured(CONFIG)) {
        showToast('❌ A config.js nincs konfigurálva.', true);
        return;
    }

    resetSessionActivity();
    isBusy = true;
    setSyncState('loading', 'Mentés...');

    const snapshot = cloneRadarData(radarData);
    radarData = cloneRadarData(nextData);
    renderAll();

    try {
        // Ha még nincs SHA (pl. első írás), lekérjük a legfrissebb állapotot
        if (currentFileSha === null) {
            const headRes = await fetch(buildContentsApiUrl(true), {
                method: 'GET',
                cache: 'no-store',
                headers: buildGitHubHeaders(authToken)
            });
            if (headRes.ok) {
                const headMeta = await headRes.json();
                if (headMeta && typeof headMeta.sha === 'string') {
                    currentFileSha = headMeta.sha;
                }
            }
        }

        const serialized = serializeRadarData(radarData);
        const bodyObj = {
            message: commitSummary || `radar: frissítés (${formatDateKey(new Date())})`,
            content: utf8ToBase64(serialized),
            branch: CONFIG.githubBranch
        };
        if (currentFileSha) {
            bodyObj.sha = currentFileSha;
        }

        const res = await fetch(buildContentsApiUrl(false), {
            method: 'PUT',
            cache: 'no-store',
            headers: {
                ...buildGitHubHeaders(authToken),
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(bodyObj)
        });

        let respJson = null;
        try { respJson = await res.json(); } catch (_) { respJson = null; }

        if (res.status === 401 || res.status === 403) {
            radarData = snapshot;
            renderAll();
            performLogout('❌ Jogosulatlan kérés vagy lejárt token — munkamenet lezárva.');
            return;
        }

        if (res.status === 409 || res.status === 422) {
            radarData = snapshot;
            renderAll();
            setSyncState('error', 'Ütközés');
            showToast('⚠️ Másik admin közben módosított — adatok újratöltése...', true);
            await fetchRadarData(false);
            return;
        }

        if (!res.ok || !respJson || !respJson.content || typeof respJson.content.sha !== 'string') {
            throw new Error(`Mentési hiba (HTTP ${res.status})`);
        }

        currentFileSha = respJson.content.sha;
        writePublicCache(`"${respJson.content.sha}"`, serialized);
        setSyncState('ok', 'Szinkronizálva');
        el.footerSyncInfo.textContent = `GitHubra mentve • ${new Date().toLocaleTimeString('hu-HU')}`;
        showToast(successMessage);
    } catch (err) {
        radarData = snapshot;
        renderAll();
        setSyncState('error', 'Mentési hiba');
        showToast(`❌ Mentési hiba: ${err.message}`, true);
    } finally {
        isBusy = false;
    }
}

/* =========================================================
   RENDERELÉS (SZIGORÚAN CSAK textContent ÉS createElement)
   ========================================================= */
function renderAll() {
    const stats = calculateStats(radarData);
    renderBanner(stats);
    renderStats(stats);
    renderCalendar();
    renderDayDetail(selectedDateKey);
    renderHistory(stats.absentKeys);
    renderAdminUI();
}

function renderBanner(stats) {
    const today = new Date();
    const entry = radarData[stats.todayKey];
    el.todayDateDisplay.textContent = stats.todayKey.replace(/-/g, '.');

    el.statusBanner.classList.remove('banner-weekend', 'banner-absent', 'banner-present', 'banner-empty');
    el.statusPill.classList.remove('pill-cyan', 'pill-fuchsia', 'pill-rose', 'pill-emerald');

    if (isWeekend(today)) {
        el.statusBanner.classList.add('banner-weekend');
        el.statusPill.classList.add('pill-fuchsia');
        el.statusEmoji.textContent = '🛋️';
        el.statusPillText.textContent = 'HÉTVÉGE';
        el.statusTitle.textContent = 'Hétvége — ma nincs tanítás';
        el.statusNote.textContent = stats.currentStreak > 0
            ? `Az aktuális ${stats.currentStreak} napos streak hétfőig biztonságban pihen.`
            : 'A radar hétfő reggelig készenléti módban figyel.';
    } else if (entry && entry.status === 'absent') {
        el.statusBanner.classList.add('banner-absent');
        el.statusPill.classList.add('pill-rose');
        el.statusEmoji.textContent = '🔥';
        el.statusPillText.textContent = 'HIÁNYZIK MA';
        el.statusTitle.textContent = 'RIADÓ: Ábel ma hiányzik! 🔥';
        el.statusNote.textContent = entry.note
            ? `Kifogás: „${entry.note}”`
            : 'Üres a padja, a hiányzás-számláló pörög.';
    } else if (entry && entry.status === 'present') {
        el.statusBanner.classList.add('banner-present');
        el.statusPill.classList.add('pill-emerald');
        el.statusEmoji.textContent = '✅';
        el.statusPillText.textContent = 'MA JELEN VAN';
        el.statusTitle.textContent = 'Történelmi pillanat: Ábel ma itt van! 👀';
        el.statusNote.textContent = entry.note
            ? `Megjegyzés: „${entry.note}”`
            : 'Ritka esemény, Ábel megjelent az órán.';
    } else {
        el.statusBanner.classList.add('banner-empty');
        el.statusPill.classList.add('pill-cyan');
        el.statusEmoji.textContent = '📡';
        el.statusPillText.textContent = 'MÉG NINCS RÖGZÍTVE';
        el.statusTitle.textContent = 'Még nincs rögzítve a mai nap';
        el.statusNote.textContent = 'A mai státusz admin módban állítható be.';
    }
}

function renderStats(stats) {
    el.valCurrentStreak.textContent = `${stats.currentStreak} nap`;
    el.valRecordStreak.textContent = `${stats.recordStreak} nap`;
    el.valTotalAbsent.textContent = `${stats.totalAbsent} nap`;

    if (stats.attendanceRate === null) {
        el.valAttendanceRate.textContent = '—';
        el.subAttendanceRate.textContent = 'Még nincs rögzített nap';
    } else {
        el.valAttendanceRate.textContent = `${stats.attendanceRate}%`;
        el.subAttendanceRate.textContent = `${stats.totalRecorded} rögzített napból`;
    }

    if (stats.currentStreak >= 2) {
        el.cardCurrentStreak.classList.add('fire-glow');
        el.subCurrentStreak.textContent = 'Lángol a sorozat! 🔥';
    } else {
        el.cardCurrentStreak.classList.remove('fire-glow');
        el.subCurrentStreak.textContent = 'Hétvégék átugorva';
    }
}

function renderCalendar() {
    el.calendarGrid.textContent = '';

    const year = viewDate.getFullYear();
    const month = viewDate.getMonth();
    el.calendarTitle.textContent = `${year}. ${MONTH_NAMES[month]}`;

    const firstDay = new Date(year, month, 1);
    const startOffset = (firstDay.getDay() + 6) % 7;
    const daysInMonth = new Date(year, month + 1, 0).getDate();
    const todayKey = formatDateKey(new Date());

    for (let i = 0; i < startOffset; i++) {
        const emptyCell = document.createElement('div');
        emptyCell.className = 'cal-empty';
        el.calendarGrid.appendChild(emptyCell);
    }

    for (let day = 1; day <= daysInMonth; day++) {
        const dateObj = new Date(year, month, day);
        const key = formatDateKey(dateObj);
        const entry = radarData[key];
        const wknd = isWeekend(dateObj);
        const note = entry && entry.note ? entry.note : '';

        const cell = document.createElement('button');
        cell.type = 'button';
        cell.className = 'cal-day';

        if (entry && entry.status === 'absent') {
            cell.classList.add('is-absent');
        } else if (entry && entry.status === 'present') {
            cell.classList.add('is-present');
        } else if (wknd) {
            cell.classList.add('is-weekend');
        }

        if (key === todayKey) cell.classList.add('is-today');
        if (key === selectedDateKey) cell.classList.add('is-selected');

        const topRow = document.createElement('div');
        topRow.className = 'cal-top-row';

        const numSpan = document.createElement('span');
        numSpan.className = 'cal-num';
        if (key === todayKey) numSpan.classList.add('today-num');
        numSpan.textContent = String(day);

        const badgeSpan = document.createElement('span');
        badgeSpan.className = 'cal-badge';
        if (entry && entry.status === 'absent') badgeSpan.textContent = '🔥';
        else if (entry && entry.status === 'present') badgeSpan.textContent = '✅';

        topRow.appendChild(numSpan);
        topRow.appendChild(badgeSpan);
        cell.appendChild(topRow);

        if (note) {
            cell.title = `${key}: ${note}`;

            const notePill = document.createElement('div');
            notePill.className = 'cal-note-pill';
            if (entry.status === 'present') notePill.classList.add('note-present');
            notePill.textContent = note;
            cell.appendChild(notePill);

            const noteDot = document.createElement('span');
            noteDot.className = 'cal-note-dot';
            cell.appendChild(noteDot);
        }

        cell.addEventListener('click', () => {
            selectedDateKey = key;
            renderCalendar();
            renderDayDetail(key);
            if (isAuthenticated()) {
                resetSessionActivity();
                openEditDayModal(key);
            }
        });

        el.calendarGrid.appendChild(cell);
    }
}

function renderDayDetail(key) {
    el.detailDate.textContent = key.replace(/-/g, '.');
    const entry = radarData[key];
    const d = parseDateKey(key);

    if (entry && entry.status === 'absent') {
        el.detailText.textContent = entry.note
            ? `🔥 Hiányzott — Kifogás: „${entry.note}”`
            : '🔥 Hiányzott ezen a napon (nincs megadott kifogás).';
    } else if (entry && entry.status === 'present') {
        el.detailText.textContent = entry.note
            ? `✅ Jelen volt — Megjegyzés: „${entry.note}”`
            : '✅ Ábel jelen volt ezen a napon.';
    } else if (isWeekend(d)) {
        el.detailText.textContent = '🛋️ Hétvége — nincs tanítás.';
    } else {
        el.detailText.textContent = '⚪ Nincs rögzített adat erre a napra.';
    }
}

function renderHistory(absentKeys) {
    el.historyList.textContent = '';
    const sortedDesc = [...absentKeys].reverse();
    el.historyCount.textContent = `${sortedDesc.length} db`;

    if (sortedDesc.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'history-empty';
        empty.textContent = 'Még nincs rögzített hiányzás.';
        el.historyList.appendChild(empty);
        return;
    }

    sortedDesc.slice(0, 15).forEach((key) => {
        const entry = radarData[key];
        const item = document.createElement('div');
        item.className = 'history-item';

        const iconBox = document.createElement('div');
        iconBox.className = 'history-icon-box';
        iconBox.textContent = '🔥';

        const info = document.createElement('div');
        info.className = 'history-info';

        const noteEl = document.createElement('div');
        noteEl.className = 'history-note';
        noteEl.textContent = (entry && entry.note) ? entry.note : 'Nincs megadott kifogás';

        const dateEl = document.createElement('div');
        dateEl.className = 'history-date';
        dateEl.textContent = key.replace(/-/g, '.');

        info.appendChild(noteEl);
        info.appendChild(dateEl);
        item.appendChild(iconBox);
        item.appendChild(info);
        el.historyList.appendChild(item);
    });
}

function renderAdminUI() {
    if (isAuthenticated()) {
        el.adminBar.classList.remove('hidden');
        el.authIcon.textContent = '🔓';
        el.authLabel.textContent = 'Kilépés';
        el.btnAdminAuth.classList.add('is-auth');
    } else {
        el.adminBar.classList.add('hidden');
        el.authIcon.textContent = '🔒';
        el.authLabel.textContent = 'Admin';
        el.btnAdminAuth.classList.remove('is-auth');
    }
}

/* =========================================================
   ADMIN BELÉPÉS MODAL & HELYI SZÉF KEZELÉS
   ========================================================= */
function showLoginError(targetEl, msg) {
    targetEl.textContent = `❌ ${msg}`;
    targetEl.classList.remove('hidden');
}

function clearLoginErrors() {
    el.loginErrorText.classList.add('hidden');
    el.vaultUnlockError.classList.add('hidden');
}

function switchLoginView(mode) {
    clearLoginErrors();
    const vaultExists = hasVault();

    if (mode === 'vault' && vaultExists) {
        el.vaultUnlockSection.classList.remove('hidden');
        el.patLoginSection.classList.add('hidden');
        setTimeout(() => el.inputVaultUnlockPass.focus(), 60);
    } else {
        el.vaultUnlockSection.classList.add('hidden');
        el.patLoginSection.classList.remove('hidden');
        el.backToVaultRow.classList.toggle('hidden', !vaultExists);
        setTimeout(() => el.inputAdminToken.focus(), 60);
    }
}

function openLoginModal() {
    if (isFramedBlocked) {
        showToast('❌ Keretbe ágyazott módban az admin belépés tiltott.', true);
        return;
    }

    clearSensitiveInputs();
    clearLoginErrors();
    el.chkSaveVault.checked = false;
    el.vaultCreateFields.classList.add('hidden');

    const secure = isSecureOrigin(window.location);
    el.loginHttpsWarning.classList.toggle('hidden', secure);
    el.btnSubmitLogin.disabled = !secure;
    el.btnSubmitVaultUnlock.disabled = !secure;

    switchLoginView(hasVault() ? 'vault' : 'pat');
    openModal(el.loginModal);
}

async function handlePatLoginSubmit(e) {
    e.preventDefault();
    clearLoginErrors();

    const token = el.inputAdminToken.value.trim();
    const wantVault = el.chkSaveVault.checked;
    const pass1 = el.inputNewVaultPass.value;
    const pass2 = el.inputNewVaultPassConfirm.value;

    if (!token) {
        showLoginError(el.loginErrorText, 'Add meg a GitHub Fine-Grained Tokent!');
        return;
    }

    if (wantVault) {
        if (pass1.length < MIN_PASSPHRASE_LENGTH) {
            showLoginError(el.loginErrorText, `A széf jelmondatának legalább ${MIN_PASSPHRASE_LENGTH} karakteresnek kell lennie.`);
            return;
        }
        if (pass1 !== pass2) {
            showLoginError(el.loginErrorText, 'A két jelmondat nem egyezik.');
            return;
        }
    }

    el.btnSubmitLogin.disabled = true;
    try {
        await verifyTokenAgainstGitHub(token);

        if (wantVault) {
            await saveEncryptedToken({
                token,
                passphrase: pass1,
                contextBinding: getVaultContextBinding()
            });
        }

        clearSensitiveInputs();
        setAuthenticatedSession(token);
        closeModal(el.loginModal);
        showToast(wantVault ? '🔓 Belépve! A token titkosítva mentve ezen az eszközön.' : '🔓 Sikeres admin belépés (csak memóriában)!');
        await fetchRadarData(false);
    } catch (err) {
        showLoginError(el.loginErrorText, err.message || 'Sikertelen hitelesítés.');
    } finally {
        el.btnSubmitLogin.disabled = !isSecureOrigin(window.location);
    }
}

async function handleVaultUnlockSubmit(e) {
    e.preventDefault();
    clearLoginErrors();

    const pass = el.inputVaultUnlockPass.value;
    if (!pass) {
        showLoginError(el.vaultUnlockError, 'Add meg a széf jelmondatát!');
        return;
    }

    el.btnSubmitVaultUnlock.disabled = true;
    try {
        const token = await unlockEncryptedToken({
            passphrase: pass,
            contextBinding: getVaultContextBinding()
        });

        await verifyTokenAgainstGitHub(token);
        clearSensitiveInputs();
        setAuthenticatedSession(token);
        closeModal(el.loginModal);
        showToast('🔓 Helyi széf feloldva, sikeres admin belépés!');
        await fetchRadarData(false);
    } catch (err) {
        el.inputVaultUnlockPass.value = '';
        if (err && err.code === 'VAULT_WIPED') {
            showToast('🛡️ Túl sok hibás próbálkozás — a helyi széf megsemmisült.', true);
            switchLoginView('pat');
            showLoginError(el.loginErrorText, err.message);
        } else {
            showLoginError(el.vaultUnlockError, err.message || 'Sikertelen feloldás.');
            el.inputVaultUnlockPass.focus();
        }
    } finally {
        el.btnSubmitVaultUnlock.disabled = !isSecureOrigin(window.location);
    }
}

/* =========================================================
   NAP SZERKESZTÉSE MODAL
   ========================================================= */
function updateEditStatusButtons() {
    el.optAbsent.classList.remove('active-absent', 'active-present', 'active-clear');
    el.optPresent.classList.remove('active-absent', 'active-present', 'active-clear');
    el.optClear.classList.remove('active-absent', 'active-present', 'active-clear');

    if (editingStatus === 'absent') el.optAbsent.classList.add('active-absent');
    else if (editingStatus === 'present') el.optPresent.classList.add('active-present');
    else el.optClear.classList.add('active-clear');

    el.editNoteWrapper.classList.toggle('hidden', editingStatus === 'clear');
}

function updateCharCount() {
    el.noteCharCount.textContent = `${el.inputDayNote.value.length} / ${MAX_NOTE_LENGTH}`;
}

function openEditDayModal(key) {
    editingDateKey = key;
    el.editModalDate.textContent = key.replace(/-/g, '.');
    const entry = radarData[key];
    if (entry) {
        editingStatus = entry.status;
        el.inputDayNote.value = entry.note || '';
    } else {
        editingStatus = 'absent';
        el.inputDayNote.value = '';
    }
    updateEditStatusButtons();
    updateCharCount();
    openModal(el.editDayModal);
}

/* =========================================================
   ESEMÉNYKEZELŐK BEKÖTÉSE
   ========================================================= */
function bindEvents() {
    // Aktivitás figyelése az automatikus kijelentkezés újraindításához
    ['pointerdown', 'keydown'].forEach((evt) => {
        document.addEventListener(evt, resetSessionActivity, { passive: true });
    });

    // Fülre visszaváltáskor automatikus frissítés (ETag miatt 0 kvóta, ha nincs új adat)
    document.addEventListener('visibilitychange', () => {
        if (
            document.visibilityState === 'visible' &&
            !isBusy &&
            Date.now() - lastFetchTimestamp >= AUTO_REFRESH_MIN_GAP_MS
        ) {
            fetchRadarData(false);
        }
    });

    el.btnRefresh.addEventListener('click', () => fetchRadarData(true));

    el.btnPrevMonth.addEventListener('click', () => {
        viewDate.setMonth(viewDate.getMonth() - 1);
        renderCalendar();
    });

    el.btnNextMonth.addEventListener('click', () => {
        viewDate.setMonth(viewDate.getMonth() + 1);
        renderCalendar();
    });

    el.btnTodayMonth.addEventListener('click', () => {
        const now = new Date();
        viewDate = new Date(now.getFullYear(), now.getMonth(), 1);
        selectedDateKey = formatDateKey(now);
        renderAll();
    });

    el.btnAdminAuth.addEventListener('click', () => {
        if (isAuthenticated()) {
            performLogout();
        } else {
            openLoginModal();
        }
    });

    el.btnLogoutBar.addEventListener('click', () => performLogout());

    // Login modal események
    el.loginForm.addEventListener('submit', handlePatLoginSubmit);
    el.vaultUnlockForm.addEventListener('submit', handleVaultUnlockSubmit);

    el.chkSaveVault.addEventListener('change', () => {
        el.vaultCreateFields.classList.toggle('hidden', !el.chkSaveVault.checked);
    });

    el.btnSwitchToPatMode.addEventListener('click', () => switchLoginView('pat'));
    el.btnSwitchToVaultMode.addEventListener('click', () => switchLoginView('vault'));

    el.btnDeleteVault.addEventListener('click', () => {
        clearVault();
        clearSensitiveInputs();
        switchLoginView('pat');
        showToast('🗑️ Helyi titkosított széf törölve erről az eszközről.');
    });

    el.btnCancelLogin.addEventListener('click', () => {
        clearSensitiveInputs();
        closeModal(el.loginModal);
    });
    el.btnCancelVaultUnlock.addEventListener('click', () => {
        clearSensitiveInputs();
        closeModal(el.loginModal);
    });

    // Admin gyorsgombok
    el.btnTodayAbsent.addEventListener('click', () => {
        const todayKey = formatDateKey(new Date());
        const existingNote = radarData[todayKey] ? radarData[todayKey].note : '';
        const next = cloneRadarData(radarData);
        next[todayKey] = { status: 'absent', note: existingNote };
        selectedDateKey = todayKey;
        saveRadarData(next, '🔥 Mai hiányzás mentve a GitHub repóba.', `radar: ${todayKey} hiányzott`);
    });

    el.btnTodayPresent.addEventListener('click', () => {
        const todayKey = formatDateKey(new Date());
        const existingNote = radarData[todayKey] ? radarData[todayKey].note : '';
        const next = cloneRadarData(radarData);
        next[todayKey] = { status: 'present', note: existingNote };
        selectedDateKey = todayKey;
        saveRadarData(next, '✅ Mai jelenlét mentve a GitHub repóba.', `radar: ${todayKey} jelen volt`);
    });

    el.btnTodayClear.addEventListener('click', () => {
        const todayKey = formatDateKey(new Date());
        const next = cloneRadarData(radarData);
        delete next[todayKey];
        selectedDateKey = todayKey;
        saveRadarData(next, '🗑️ Mai nap törölve a GitHub repóból.', `radar: ${todayKey} törölve`);
    });

    // Összes adat törlése modal (megerősítő szóval)
    el.btnOpenClearAll.addEventListener('click', () => {
        el.inputConfirmClearWord.value = '';
        el.btnConfirmClearAll.disabled = true;
        openModal(el.confirmClearModal);
        setTimeout(() => el.inputConfirmClearWord.focus(), 60);
    });

    el.inputConfirmClearWord.addEventListener('input', () => {
        const matches = el.inputConfirmClearWord.value.trim().toUpperCase() === CONFIRM_DELETE_WORD;
        el.btnConfirmClearAll.disabled = !matches;
    });

    el.btnCancelClearAll.addEventListener('click', () => {
        el.inputConfirmClearWord.value = '';
        closeModal(el.confirmClearModal);
    });

    el.btnConfirmClearAll.addEventListener('click', () => {
        if (el.inputConfirmClearWord.value.trim().toUpperCase() !== CONFIRM_DELETE_WORD) return;
        el.inputConfirmClearWord.value = '';
        closeModal(el.confirmClearModal);
        saveRadarData(createEmptyRadarData(), '🗑️ Összes adat törölve a GitHub repóból.', 'radar: összes adat törölve');
    });

    // Nap szerkesztése modal
    el.optAbsent.addEventListener('click', () => { editingStatus = 'absent'; updateEditStatusButtons(); });
    el.optPresent.addEventListener('click', () => { editingStatus = 'present'; updateEditStatusButtons(); });
    el.optClear.addEventListener('click', () => { editingStatus = 'clear'; updateEditStatusButtons(); });

    el.inputDayNote.addEventListener('input', updateCharCount);

    el.excuseChips.addEventListener('click', (e) => {
        const btn = e.target.closest('.chip-btn');
        if (!btn) return;
        const excuse = btn.getAttribute('data-excuse') || '';
        el.inputDayNote.value = sanitizeNote(excuse);
        updateCharCount();
    });

    el.btnCancelEdit.addEventListener('click', () => closeModal(el.editDayModal));

    el.btnSaveEdit.addEventListener('click', () => {
        if (!editingDateKey) return;
        const next = cloneRadarData(radarData);
        let commitMsg;
        if (editingStatus === 'clear') {
            delete next[editingDateKey];
            commitMsg = `radar: ${editingDateKey} törölve`;
        } else {
            next[editingDateKey] = {
                status: editingStatus,
                note: sanitizeNote(el.inputDayNote.value)
            };
            commitMsg = `radar: ${editingDateKey} (${editingStatus})`;
        }
        closeModal(el.editDayModal);
        saveRadarData(next, '✅ Módosítás mentve a GitHub repóba.', commitMsg);
    });

    // Modal bezárása háttérre kattintva vagy ESC-re
    [el.loginModal, el.editDayModal, el.confirmClearModal].forEach((modal) => {
        modal.addEventListener('click', (e) => {
            if (e.target === modal) {
                if (modal === el.loginModal) clearSensitiveInputs();
                closeModal(modal);
            }
        });
    });

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            clearSensitiveInputs();
            [el.loginModal, el.editDayModal, el.confirmClearModal].forEach(closeModal);
        }
    });

    // Hátralévő próbálkozások kiírása széf feloldáskor, ha volt korábbi hiba
    if (hasVault()) {
        const left = getRemainingAttempts();
        if (left < 5) {
            showLoginError(el.vaultUnlockError, `Korábbi hibás kísérletek — hátralévő próbálkozások: ${left}`);
        }
    }
}

/* =========================================================
   INDÍTÁS
   ========================================================= */
function init() {
    checkRuntimeSecurityGuards();
    bindEvents();
    renderAll();
    fetchRadarData(false);
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
} else {
    init();
}
