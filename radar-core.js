'use strict';

export const MAX_NOTE_LENGTH = 200;
export const MAX_ENTRIES = 2000;
export const MAX_RAW_JSON_BYTES = 262144; // 256 KB DoS védelem
export const MIN_YEAR = 2020;
export const MAX_YEAR = 2100;

export const MONTH_NAMES = Object.freeze([
    'Január', 'Február', 'Március', 'Április', 'Május', 'Június',
    'Július', 'Augusztus', 'Szeptember', 'Október', 'November', 'December'
]);

const DATE_KEY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
// Vezérlőkarakterek és Unicode BiDi spoofing (Trojan Source) karakterek
const DANGEROUS_CHARS_RE = /[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const TOKEN_CHAR_RE = /^[\x21-\x7E]{20,255}$/;

export function formatDateKey(date) {
    const y = date.getFullYear();
    const m = String(date.getMonth() + 1).padStart(2, '0');
    const d = String(date.getDate()).padStart(2, '0');
    return `${y}-${m}-${d}`;
}

export function isValidDateKey(key) {
    if (typeof key !== 'string' || FORBIDDEN_KEYS.has(key)) return false;
    const match = DATE_KEY_RE.exec(key);
    if (!match) return false;

    const y = Number(match[1]);
    const m = Number(match[2]);
    const d = Number(match[3]);
    if (y < MIN_YEAR || y > MAX_YEAR || m < 1 || m > 12 || d < 1 || d > 31) {
        return false;
    }

    const check = new Date(y, m - 1, d);
    return (
        check.getFullYear() === y &&
        check.getMonth() === m - 1 &&
        check.getDate() === d
    );
}

export function parseDateKey(key) {
    const [y, m, d] = key.split('-').map(Number);
    return new Date(y, m - 1, d);
}

export function isWeekend(date) {
    const day = date.getDay();
    return day === 0 || day === 6;
}

export function getPrevSchoolDay(date) {
    const d = new Date(date.getFullYear(), date.getMonth(), date.getDate());
    do {
        d.setDate(d.getDate() - 1);
    } while (isWeekend(d));
    return d;
}

export function getNextSchoolDay(date) {
    const d = new Date(date.getFullYear(), date.getMonth(), date.getDate());
    do {
        d.setDate(d.getDate() + 1);
    } while (isWeekend(d));
    return d;
}

export function sanitizeNote(text) {
    if (typeof text !== 'string') return '';
    return text.replace(DANGEROUS_CHARS_RE, '').trim().slice(0, MAX_NOTE_LENGTH);
}

export function createEmptyRadarData() {
    return Object.create(null);
}

export function cloneRadarData(source) {
    const copy = Object.create(null);
    if (!source || typeof source !== 'object') return copy;
    for (const key of Object.keys(source)) {
        if (!isValidDateKey(key)) continue;
        const entry = source[key];
        if (entry && (entry.status === 'absent' || entry.status === 'present')) {
            copy[key] = {
                status: entry.status,
                note: sanitizeNote(entry.note)
            };
        }
    }
    return copy;
}

export function sanitizeDataObject(raw) {
    const clean = Object.create(null);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        return clean;
    }

    const validKeys = Object.keys(raw)
        .filter((k) => isValidDateKey(k))
        .sort();

    let count = 0;
    for (const key of validKeys) {
        if (count >= MAX_ENTRIES) break;
        const val = raw[key];
        if (!val || typeof val !== 'object' || Array.isArray(val)) continue;
        if (val.status === 'absent' || val.status === 'present') {
            clean[key] = {
                status: val.status,
                note: sanitizeNote(val.note)
            };
            count++;
        }
    }

    return clean;
}

export function parseAndValidateJsonText(rawText) {
    if (typeof rawText !== 'string') {
        throw new Error('Érvénytelen adatforrás válasz.');
    }
    const byteLength = new TextEncoder().encode(rawText).byteLength;
    if (byteLength > MAX_RAW_JSON_BYTES) {
        throw new Error('Az adatfájl meghaladja a megengedett 256 KB méretkorlátot.');
    }
    const parsed = JSON.parse(rawText);
    return sanitizeDataObject(parsed);
}

export function serializeRadarData(radarData) {
    const sanitized = sanitizeDataObject(radarData);
    const plain = {};
    for (const key of Object.keys(sanitized).sort()) {
        plain[key] = sanitized[key];
    }
    return `${JSON.stringify(plain, null, 2)}\n`;
}

export function utf8ToBase64(text) {
    const bytes = new TextEncoder().encode(text);
    const chunkSize = 0x8000;
    let binary = '';
    for (let i = 0; i < bytes.length; i += chunkSize) {
        const chunk = bytes.subarray(i, i + chunkSize);
        binary += String.fromCharCode(...chunk);
    }
    return btoa(binary);
}

export function base64ToUtf8(base64) {
    if (typeof base64 !== 'string') {
        throw new Error('Érvénytelen Base64 tartalom.');
    }
    const normalized = base64.replace(/\s+/g, '');
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

export function looksLikeGitHubToken(token) {
    if (typeof token !== 'string') return false;
    const trimmed = token.trim();
    return TOKEN_CHAR_RE.test(trimmed);
}

export function isSecureOrigin(loc) {
    if (!loc || typeof loc.protocol !== 'string') return false;
    if (loc.protocol === 'https:') return true;
    if (loc.protocol === 'http:') {
        const host = (loc.hostname || '').toLowerCase();
        return host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
    }
    return false;
}

export function calculateStats(radarData, todayInput = new Date()) {
    const today = new Date(
        todayInput.getFullYear(),
        todayInput.getMonth(),
        todayInput.getDate()
    );
    const todayKey = formatDateKey(today);
    const isAbsent = (k) => Boolean(radarData[k] && radarData[k].status === 'absent');

    // Aktuális streak (hétvégéket átugorva)
    let currentStreak = 0;
    let cursor = new Date(today.getFullYear(), today.getMonth(), today.getDate());

    if (isWeekend(cursor) || !radarData[todayKey]) {
        cursor = getPrevSchoolDay(cursor);
    }

    let guard = 0;
    while (isAbsent(formatDateKey(cursor)) && guard < MAX_ENTRIES) {
        currentStreak++;
        cursor = getPrevSchoolDay(cursor);
        guard++;
    }

    const allKeys = Object.keys(radarData);
    const absentKeys = allKeys.filter((k) => radarData[k].status === 'absent').sort();
    const presentKeys = allKeys.filter((k) => radarData[k].status === 'present');
    const totalRecorded = absentKeys.length + presentKeys.length;
    const attendanceRate = totalRecorded > 0
        ? Math.round((presentKeys.length / totalRecorded) * 100)
        : null;

    const absentSet = new Set(absentKeys);
    let recordStreak = 0;

    for (const key of absentKeys) {
        const d = parseDateKey(key);
        if (isWeekend(d)) continue;

        const prevKey = formatDateKey(getPrevSchoolDay(d));
        if (!absentSet.has(prevKey)) {
            let len = 0;
            let runner = new Date(d.getFullYear(), d.getMonth(), d.getDate());
            let innerGuard = 0;
            while (absentSet.has(formatDateKey(runner)) && innerGuard < MAX_ENTRIES) {
                len++;
                runner = getNextSchoolDay(runner);
                innerGuard++;
            }
            if (len > recordStreak) recordStreak = len;
        }
    }

    return {
        todayKey,
        currentStreak,
        recordStreak,
        totalAbsent: absentKeys.length,
        totalRecorded,
        attendanceRate,
        absentKeys
    };
}
