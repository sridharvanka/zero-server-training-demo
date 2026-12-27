/* ==========================================================================
   Redactor core: whole-value tokenization, deterministic secret detectors,
   safe-value guards, and pluggable classifier scoring.
   Shared between index.html (browser) and redactor-core.test.mjs (Node).
   ========================================================================== */

const CODE_KEYWORDS = new Set([
    "const", "let", "var", "function", "return", "import", "from",
    "false", "true", "null", "undefined", "class", "default", "export",
    "if", "else", "for", "while", "switch", "case", "break", "continue",
    "async", "await", "this", "new", "typeof", "provider", "openai"
]);

const SAFE_KEY_NAMES = new Set([
    "host", "db_host", "hostname", "server", "endpoint", "url", "api_url",
    "uri", "port", "db_port", "user", "db_user", "username", "login",
    "email", "region", "node_location", "location", "provider", "env",
    "environment", "database", "db_name", "name", "title", "time", "date"
]);

const SECRET_KEY_HINT = /(?:^|_|-)(?:aws_secret|secret_key|client_secret|access_secret|pass(?:word|wd)?|db_pass|api_key|access_key|private_key|auth_token|access_token|refresh_token|bearer_token|signing_key|backup_key|token|credential)$/i;

// Known secret formats that must always be redacted whole (including slashes/+/=)
const DEFINITE_SECRET_PATTERNS = [
    /^AKIA[0-9A-Z]{16}$/,                                         // AWS Access Key ID
    /^ASIA[0-9A-Z]{16}$/,                                         // AWS STS Access Key ID
    /^(?:sk|pk|rk)_(?:live|test|prod)_[A-Za-z0-9_\-]{8,}$/,       // Stripe / API keys
    /^sk-[A-Za-z0-9_\-]{16,}$/,                                   // OpenAI-style keys
    /^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$/,                 // GitHub classic tokens
    /^github_pat_[A-Za-z0-9_]{20,}$/,                             // GitHub fine-grained tokens
    /^xox[baprs]-[A-Za-z0-9\-]{10,}$/,                            // Slack tokens
    /^AIza[0-9A-Za-z_\-]{30,}$/,                                  // Google API keys
    /^eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}$/ // JWT
];

// Connection string with embedded credentials: scheme://user:password@host...
const CONN_STRING_CRED_RE = /([a-zA-Z][a-zA-Z0-9+.\-]*:\/\/[^:\s"'`/@]+:)([^@\s"'`]+)(@)/g;

// Plain URLs without embedded credentials
const PLAIN_URL_RE = /^https?:\/\/[^\s"'`]+$/i;

// Common safe non-secret values
const SAFE_VALUE_PATTERNS = [
    /^\d{1,2}(:\d{2})?(am|pm)$/i,                                 // 10am, 2:30pm
    /^\d{4}-\d{2}-\d{2}(T[\d:.Z+-]+)?$/,                          // ISO dates
    /^\d{1,5}$/,                                                  // standalone ports / small numbers
    /^(?:us|eu|ap|sa|ca|me|af)-(?:north|south|east|west|central|northeast|southeast|northwest|southwest)-\d+$/i, // cloud regions
    /^(?:localhost|(?:[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?\.)+(?:com|net|org|io|dev|app|me|local|internal|lan|edu|gov|cloud|ai)(?::\d+)?)$/i, // hostnames
    /^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$/,                         // IPv4
    /^[a-z]+(?:_[a-z]+)*$/                                        // plain lowercase identifiers without digits
];

function shannonEntropy(str) {
    if (!str) return 0;
    const counts = new Map();
    for (const ch of str) {
        counts.set(ch, (counts.get(ch) || 0) + 1);
    }
    let entropy = 0;
    for (const count of counts.values()) {
        const p = count / str.length;
        entropy -= p * Math.log2(p);
    }
    return entropy;
}

function isLikelyAwsOrHighEntropySecret(token, keyHintSecret) {
    // 40-char AWS Secret Access Key (often contains / and +)
    if (token.length === 40 && /^[A-Za-z0-9/+=]{40}$/.test(token)) {
        const classes = [/[a-z]/, /[A-Z]/, /\d/, /[/+=]/].filter((re) => re.test(token)).length;
        if (classes >= 3 && shannonEntropy(token) >= 3.6) return true;
    }
    // General high-entropy token (e.g. slash/base64 secret or long random key)
    if (token.length >= 20 && /^[A-Za-z0-9/+_=.\-]+$/.test(token) && !PLAIN_URL_RE.test(token)) {
        const hasSlashOrPlus = /[/+]/.test(token);
        const mixedCase = /[a-z]/.test(token) && /[A-Z]/.test(token);
        const hasDigits = /\d/.test(token);
        const ent = shannonEntropy(token);
        if ((hasSlashOrPlus && mixedCase && hasDigits && ent >= 3.8) || (keyHintSecret && ent >= 3.5)) {
            return true;
        }
    }
    return false;
}

function isKnownSafeValue(token, keyName) {
    if (!token || token.length <= 2) return true;
    if (CODE_KEYWORDS.has(token)) return true;
    if (PLAIN_URL_RE.test(token)) return true;
    if (keyName && SAFE_KEY_NAMES.has(keyName.toLowerCase())) return true;
    return SAFE_VALUE_PATTERNS.some((re) => re.test(token));
}

export function extractFeatures(token, followsAssignment) {
    const length = Math.min(token.length / 32, 1.0);
    const mixedCase = (/[a-z]/.test(token) && /[A-Z]/.test(token)) ? 1 : 0;
    const hasDigits = /\d/.test(token) ? 1 : 0;
    const hasSpecial = /[-._@$%/+=]/.test(token) ? 1 : 0;
    const followsAssign = followsAssignment ? 1 : 0;
    return [length, mixedCase, hasDigits, hasSpecial, followsAssign];
}

/**
 * Redacts secrets line-by-line while preserving hosts, ports, timestamps, and usernames.
 *
 * @param {string} text
 * @param {{
 *   dataset?: Array<{ token: string, followsAssignment?: boolean, label: "secret" | "safe" }>,
 *   predictSecret?: (token: string, followsAssignment: boolean) => number,
 *   formatRedacted?: () => string,
 *   formatSafe?: (raw: string) => string
 * }} [options]
 * @returns {string}
 */
export function redactText(text, options = {}) {
    const {
        dataset = [],
        predictSecret = () => 0,
        formatRedacted = () => "[REDACTED_SECRET]",
        formatSafe = (raw) => raw
    } = options;

    const explicitLabels = new Map();
    for (const item of dataset) {
        if (item && typeof item.token === "string") {
            explicitLabels.set(item.token, item.label);
        }
    }

    const lines = String(text).split("\n");
    return lines.map((line) => redactLine(line, { explicitLabels, predictSecret, formatRedacted, formatSafe })).join("\n");
}

function redactLine(line, ctx) {
    // Preserve comment portion after // or # (unless inside :// URL or quotes)
    const commentIndex = findCommentStart(line);
    const codePart = commentIndex === -1 ? line : line.slice(0, commentIndex);
    const commentPart = commentIndex === -1 ? "" : line.slice(commentIndex);

    // First handle connection strings with embedded credentials (scheme://user:PASS@host)
    if (CONN_STRING_CRED_RE.test(codePart)) {
        CONN_STRING_CRED_RE.lastIndex = 0;
        let out = "";
        let lastIndex = 0;
        let match;
        while ((match = CONN_STRING_CRED_RE.exec(codePart)) !== null) {
            out += redactCodeSegment(codePart.slice(lastIndex, match.index), ctx);
            out += ctx.formatSafe(match[1]);
            out += ctx.formatRedacted();
            out += ctx.formatSafe(match[3]);
            lastIndex = match.index + match[0].length;
        }
        out += redactCodeSegment(codePart.slice(lastIndex), ctx);
        return out + ctx.formatSafe(commentPart);
    }

    return redactCodeSegment(codePart, ctx) + ctx.formatSafe(commentPart);
}

function findCommentStart(line) {
    let quote = null;
    for (let i = 0; i < line.length; i += 1) {
        const ch = line[i];
        if (quote) {
            if (ch === quote && line[i - 1] !== "\\") quote = null;
            continue;
        }
        if (ch === '"' || ch === "'" || ch === "`") {
            quote = ch;
            continue;
        }
        if (ch === "#") return i;
        if (ch === "/" && line[i + 1] === "/" && line[i - 1] !== ":") return i;
    }
    return -1;
}

function redactCodeSegment(segment, ctx) {
    // Keep secret-bearing values intact (including /, +, =, ., -, _) while splitting
    // on whitespace, quotes, commas, semicolons, braces, brackets, parens, and ':' / '=' operators.
    // Note: keep https://... intact as a single token so URLs are never misread as secrets.
    const tokenRe = /(https?:\/\/[^\s"'`,;)}\]]+|[A-Za-z0-9_/+.\-]+=?)/g;
    let out = "";
    let lastIndex = 0;
    let followsAssignment = false;
    let currentKeyName = null;
    let prevToken = null;
    let match;

    while ((match = tokenRe.exec(segment)) !== null) {
        const delim = segment.slice(lastIndex, match.index);
        if (delim) {
            // Track key = value / key: value context
            if (/[=:]/.test(delim)) {
                followsAssignment = true;
                currentKeyName = prevToken;
            } else if (/[,;{\n]/.test(delim)) {
                followsAssignment = false;
                currentKeyName = null;
            }
            out += ctx.formatSafe(delim);
        }

        const rawToken = match[0];
        // Handle trailing '=' when it's an assignment operator attached to an identifier (e.g. foo=bar)
        let token = rawToken;
        let trailingEq = "";
        if (rawToken.endsWith("=") && !rawToken.endsWith("==") && rawToken.length < 16 && /^[A-Za-z_][A-Za-z0-9_\-]*=$/.test(rawToken)) {
            token = rawToken.slice(0, -1);
            trailingEq = "=";
        }

        const decision = classifyToken(token, {
            followsAssignment,
            keyName: currentKeyName,
            explicitLabels: ctx.explicitLabels,
            predictSecret: ctx.predictSecret
        });

        if (decision === "secret") {
            out += ctx.formatRedacted();
        } else {
            out += ctx.formatSafe(token);
        }

        if (trailingEq) {
            out += ctx.formatSafe(trailingEq);
            followsAssignment = true;
            currentKeyName = token;
        } else if (followsAssignment) {
            followsAssignment = false;
            currentKeyName = null;
        }

        prevToken = token;
        lastIndex = match.index + rawToken.length;
    }

    if (lastIndex < segment.length) {
        out += ctx.formatSafe(segment.slice(lastIndex));
    }

    return out;
}

function classifyToken(token, { followsAssignment, keyName, explicitLabels, predictSecret }) {
    if (!token || token.length <= 2) return "safe";

    // 1. Explicit user/dataset label always wins
    if (explicitLabels.has(token)) {
        return explicitLabels.get(token);
    }

    // 2. Definite known secret patterns (even without assignment context)
    if (DEFINITE_SECRET_PATTERNS.some((re) => re.test(token))) {
        return "secret";
    }

    const keyHintSecret = Boolean(keyName && SECRET_KEY_HINT.test(keyName));

    // 3. AWS 40-char secret keys and other slash/high-entropy secrets
    if (isLikelyAwsOrHighEntropySecret(token, keyHintSecret)) {
        return "secret";
    }

    // 4. Safe-value guards prevent false positives on 10am, hosts, ports, URLs, usernames, regions
    if (isKnownSafeValue(token, keyName)) {
        return "safe";
    }

    // 5. Key name explicitly indicates a secret (e.g. DB_PASS = "db_password_xyz9183")
    if (followsAssignment && keyHintSecret && token.length >= 6 && !/^[a-z]+$/.test(token)) {
        return "secret";
    }

    // 6. Only invoke the local neural classifier for assignment values (never plain prose/identifiers)
    if (!followsAssignment) return "safe";

    const score = Number(predictSecret(token, followsAssignment)) || 0;
    return score > 0.65 ? "secret" : "safe";
}

if (typeof window !== "undefined") {
    window.SecureGateCore = { extractFeatures, redactText };
}
