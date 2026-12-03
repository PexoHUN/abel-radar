'use strict';

export const VAULT_STORAGE_KEY = 'abel_radar_sec_vault_v1';
export const PBKDF2_ITERATIONS = 600000;
export const MIN_PASSPHRASE_LENGTH = 10;
export const MAX_FAILED_ATTEMPTS = 5;

const SALT_BYTES = 16;
const IV_BYTES = 12;

function getSubtleCrypto() {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
        throw new Error('A Web Crypto API nem érhető el (HTTPS szükséges).');
    }
    return globalThis.crypto.subtle;
}

function getDefaultStorage() {
    if (typeof globalThis.localStorage === 'undefined') {
        throw new Error('A helyi tárhely nem érhető el.');
    }
    return globalThis.localStorage;
}

function bytesToBase64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) {
        bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
}

function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
    }
    return out;
}

function buildAad(contextBinding) {
    return new TextEncoder().encode(`abel-radar-vault-v1|${String(contextBinding || '')}`);
}

async function deriveAesKey(passphrase, salt, iterations) {
    const subtle = getSubtleCrypto();
    const keyMaterial = await subtle.importKey(
        'raw',
        new TextEncoder().encode(passphrase),
        'PBKDF2',
        false,
        ['deriveKey']
    );

    return subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt,
            iterations,
            hash: 'SHA-256'
        },
        keyMaterial,
        {
            name: 'AES-GCM',
            length: 256
        },
        false,
        ['encrypt', 'decrypt']
    );
}

function readVaultRecord(storage) {
    const raw = storage.getItem(VAULT_STORAGE_KEY);
    if (!raw) return null;
    try {
        const parsed = JSON.parse(raw);
        if (
            !parsed ||
            typeof parsed !== 'object' ||
            parsed.v !== 1 ||
            parsed.alg !== 'AES-256-GCM' ||
            parsed.kdf !== 'PBKDF2-SHA256' ||
            typeof parsed.salt !== 'string' ||
            typeof parsed.iv !== 'string' ||
            typeof parsed.ct !== 'string'
        ) {
            storage.removeItem(VAULT_STORAGE_KEY);
            return null;
        }
        return parsed;
    } catch (_) {
        storage.removeItem(VAULT_STORAGE_KEY);
        return null;
    }
}

export function hasVault(storage = getDefaultStorage()) {
    return readVaultRecord(storage) !== null;
}

export function clearVault(storage = getDefaultStorage()) {
    storage.removeItem(VAULT_STORAGE_KEY);
}

export function getRemainingAttempts(storage = getDefaultStorage()) {
    const record = readVaultRecord(storage);
    if (!record) return MAX_FAILED_ATTEMPTS;
    const failed = Number.isInteger(record.failedAttempts) ? record.failedAttempts : 0;
    return Math.max(0, MAX_FAILED_ATTEMPTS - failed);
}

export async function saveEncryptedToken({
    token,
    passphrase,
    contextBinding,
    iterations = PBKDF2_ITERATIONS,
    storage = getDefaultStorage()
}) {
    if (typeof token !== 'string' || token.trim().length < 20) {
        throw new Error('Érvénytelen token formátum.');
    }
    if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE_LENGTH) {
        throw new Error(`A helyi széf jelmondatának legalább ${MIN_PASSPHRASE_LENGTH} karakteresnek kell lennie.`);
    }

    const subtle = getSubtleCrypto();
    const salt = new Uint8Array(SALT_BYTES);
    const iv = new Uint8Array(IV_BYTES);
    globalThis.crypto.getRandomValues(salt);
    globalThis.crypto.getRandomValues(iv);

    const aesKey = await deriveAesKey(passphrase, salt, iterations);
    const ciphertext = await subtle.encrypt(
        {
            name: 'AES-GCM',
            iv,
            additionalData: buildAad(contextBinding),
            tagLength: 128
        },
        aesKey,
        new TextEncoder().encode(token.trim())
    );

    const record = {
        v: 1,
        alg: 'AES-256-GCM',
        kdf: 'PBKDF2-SHA256',
        iter: iterations,
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        ct: bytesToBase64(new Uint8Array(ciphertext)),
        failedAttempts: 0
    };

    storage.setItem(VAULT_STORAGE_KEY, JSON.stringify(record));
}

export async function unlockEncryptedToken({
    passphrase,
    contextBinding,
    storage = getDefaultStorage()
}) {
    const record = readVaultRecord(storage);
    if (!record) {
        const err = new Error('Nem található mentett helyi széf ezen az eszközön.');
        err.code = 'NO_VAULT';
        throw err;
    }

    if (typeof passphrase !== 'string' || passphrase.length === 0) {
        const err = new Error('Add meg a széf jelmondatát!');
        err.code = 'EMPTY_PASSPHRASE';
        throw err;
    }

    const subtle = getSubtleCrypto();
    const salt = base64ToBytes(record.salt);
    const iv = base64ToBytes(record.iv);
    const ct = base64ToBytes(record.ct);
    const iterations = Number.isInteger(record.iter) && record.iter >= 100000
        ? record.iter
        : PBKDF2_ITERATIONS;

    try {
        const aesKey = await deriveAesKey(passphrase, salt, iterations);
        const plainBuf = await subtle.decrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: buildAad(contextBinding),
                tagLength: 128
            },
            aesKey,
            ct
        );

        // Sikeres feloldás: hibaszámláló nullázása
        if (record.failedAttempts !== 0) {
            record.failedAttempts = 0;
            storage.setItem(VAULT_STORAGE_KEY, JSON.stringify(record));
        }

        return new TextDecoder('utf-8', { fatal: true }).decode(plainBuf);
    } catch (_) {
        const nextFailed = (Number.isInteger(record.failedAttempts) ? record.failedAttempts : 0) + 1;
        if (nextFailed >= MAX_FAILED_ATTEMPTS) {
            storage.removeItem(VAULT_STORAGE_KEY);
            const err = new Error('Túl sok hibás próbálkozás — a helyi titkosított széf biztonsági okból törlődött.');
            err.code = 'VAULT_WIPED';
            err.remainingAttempts = 0;
            throw err;
        }

        record.failedAttempts = nextFailed;
        storage.setItem(VAULT_STORAGE_KEY, JSON.stringify(record));
        const remaining = MAX_FAILED_ATTEMPTS - nextFailed;
        const err = new Error(`Hibás jelmondat! Hátralévő próbálkozások: ${remaining}`);
        err.code = 'INVALID_PASSPHRASE';
        err.remainingAttempts = remaining;
        throw err;
    }
}
