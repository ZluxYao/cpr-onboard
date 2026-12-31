// Direct Codex OAuth login module for cpr-onboard.
// Starts directly at https://auth.openai.com/oauth/authorize (skipping https://chatgpt.com/)
// and strictly stops on Cloudflare/Turnstile/email/phone human challenges without any bypass.
import crypto from "node:crypto";

const BUSINESS_WORKSPACE_KINDS = new Set([
  "organization",
  "team",
  "business",
  "enterprise",
  "workspace",
]);

function base64Url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function safePathname(value, authBase) {
  try {
    return new URL(String(value || ""), authBase).pathname.replace(/\/$/, "") || "/";
  } catch {
    return String(value || "");
  }
}

function isConsentOrWorkspacePath(pathname) {
  const p = String(pathname || "").toLowerCase();
  return (
    p === "/sign-in-with-chatgpt/codex/consent" ||
    p === "/consent" ||
    p === "/workspace" ||
    p.endsWith("/consent") ||
    p.includes("/consent") ||
    p.includes("/workspace")
  );
}

function isPhonePath(pathname) {
  const p = String(pathname || "").toLowerCase();
  return (
    p === "/add-phone" ||
    p.startsWith("/add-phone/") ||
    p.startsWith("/phone-otp") ||
    p.startsWith("/phone-verification")
  );
}

function isEmailOtpPath(pathname) {
  const p = String(pathname || "").toLowerCase();
  return (
    p === "/email-verification" ||
    p === "/email-otp" ||
    p === "/log-in/email-verification" ||
    p === "/log-in/email-otp"
  );
}

function isOAuthTransitionUrl(value, authBase) {
  try {
    const u = new URL(String(value || ""), authBase);
    return (
      u.origin === new URL(authBase).origin &&
      (u.pathname === "/oauth/authorize" || u.pathname === "/api/oauth/oauth2/auth")
    );
  } catch {
    return false;
  }
}

function normalizeWorkspaces(rawList) {
  if (!Array.isArray(rawList)) return [];
  const seen = new Map();
  for (const item of rawList) {
    if (!item || typeof item !== "object") continue;
    const id = String(item.id ?? item.workspace_id ?? "").trim();
    if (!id) continue;
    const kind = String(item.kind ?? item.type ?? item.structure ?? "").trim().toLowerCase();
    if (!seen.has(id)) {
      seen.set(id, { id, kind });
    }
  }
  return [...seen.values()];
}

export function pickPreferredWorkspaceId(workspaces) {
  const list = normalizeWorkspaces(workspaces);
  if (!list.length) return null;
  // CPR Team 上号优先选择非个人工作区（Team / Business / Organization），若仅有个人工作区则回退首选
  const biz = list.find((w) => BUSINESS_WORKSPACE_KINDS.has(w.kind));
  if (biz) return biz.id;
  const nonPersonal = list.find((w) => w.kind && w.kind !== "personal");
  if (nonPersonal) return nonPersonal.id;
  return list[0].id;
}

export function extractWorkspacesFromPayload(payload) {
  if (!payload || typeof payload !== "object") return [];
  const candidates = [
    payload?.["oai-client-auth-session"]?.workspaces,
    payload?.page?.payload?.workspaces,
    payload?.workspaces,
  ];
  for (const list of candidates) {
    const norm = normalizeWorkspaces(list);
    if (norm.length) return norm;
  }
  return [];
}

function readStreamWorkspaces(table) {
  if (!Array.isArray(table)) return [];
  const at = (ref) => (Number.isInteger(ref) && ref >= 0 ? table[ref] : undefined);
  const fields = (record) => {
    if (!record || typeof record !== "object" || Array.isArray(record)) return {};
    const out = {};
    for (const [key, ref] of Object.entries(record)) {
      const m = /^_(\d+)$/.exec(key);
      const name = m ? at(Number(m[1])) : "";
      if (["id", "workspace_id", "kind", "type", "structure"].includes(name)) {
        out[name] = at(ref);
      }
    }
    return out;
  };
  for (const entry of table) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    for (const [key, ref] of Object.entries(entry)) {
      const m = /^_(\d+)$/.exec(key);
      if (!m || at(Number(m[1])) !== "workspaces") continue;
      const list = at(ref);
      if (!Array.isArray(list)) continue;
      const norm = normalizeWorkspaces(list.map((item) => fields(at(item))));
      if (norm.length) return norm;
    }
  }
  return [];
}

export function extractWorkspacesFromHtml(html) {
  const source = String(html || "");
  if (!source || source.length > 2 * 1024 * 1024) return [];
  const chunks = [];
  for (const [, attrs, body] of source.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    if (/\btype\s*=\s*["']application\/json["']/i.test(attrs)) {
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        continue;
      }
      const stack = [parsed];
      while (stack.length) {
        const node = stack.pop();
        if (!node || typeof node !== "object") continue;
        if (Object.hasOwn(node, "workspaces")) {
          const norm = normalizeWorkspaces(node.workspaces);
          if (norm.length) return norm;
        }
        for (const v of Object.values(node)) {
          if (v && typeof v === "object") stack.push(v);
        }
      }
    } else {
      for (const m of body.matchAll(/\bstreamController\.enqueue\(\s*("(?:\\.|[^"\\])*")\s*\)/g)) {
        try {
          chunks.push(JSON.parse(m[1]));
        } catch {
          // ignore non-JSON chunks
        }
      }
    }
  }
  for (const frame of chunks.join("").split("\n")) {
    if (!frame.trim()) continue;
    let table;
    try {
      table = JSON.parse(frame);
    } catch {
      continue;
    }
    const norm = readStreamWorkspaces(table);
    if (norm.length) return norm;
  }
  return [];
}

export function extractWorkspacesFromCookies(cookies) {
  if (!Array.isArray(cookies) || !cookies.length) return [];
  const groups = new Map();
  for (const c of cookies) {
    const name = String(c?.name || c?.key || "");
    const m = /^oai-client-auth-session(?:\.(\d+))?$/.exec(name);
    if (!m) continue;
    const scope = `${String(c.domain || "").toLowerCase()}|${c.path || "/"}`;
    if (!groups.has(scope)) groups.set(scope, { whole: "", chunks: new Map() });
    const g = groups.get(scope);
    if (m[1] === undefined) g.whole = String(c.value || "");
    else g.chunks.set(Number(m[1]), String(c.value || ""));
  }
  const values = [];
  for (const { whole, chunks } of groups.values()) {
    if (whole) values.push(whole);
    const idxs = [...chunks.keys()].sort((a, b) => a - b);
    if (idxs.length && idxs.every((v, i) => v === i)) {
      values.push(idxs.map((i) => chunks.get(i)).join(""));
    }
  }
  for (const raw of values) {
    const candidates = [raw];
    try {
      const decodedUri = decodeURIComponent(raw);
      if (decodedUri !== raw) candidates.push(decodedUri);
    } catch {
      // ignore
    }
    for (const val of candidates) {
      const segments = val.includes(".") ? val.split(".") : [val];
      for (const seg of segments) {
        if (!seg || seg.length < 8) continue;
        try {
          const jsonText = Buffer.from(seg, "base64url").toString("utf8");
          const parsed = JSON.parse(jsonText);
          const norm = extractWorkspacesFromPayload(parsed);
          if (norm.length) return norm;
        } catch {
          // ignore
        }
      }
    }
  }
  return [];
}

function hydrateMfaPayloadIfNeeded(payload, authBase) {
  if (!payload || typeof payload !== "object") return payload;
  let next = payload;
  const rawCont = String(payload?.continue_url || payload?.page?.payload?.url || "").trim();
  if (rawCont && rawCont.startsWith("/")) {
    const absCont = new URL(rawCont, authBase).toString();
    next = { ...next, continue_url: absCont };
    if (rawCont.startsWith("/mfa-challenge/") || rawCont.startsWith("/log-in/mfa")) {
      next = { ...next, page: { ...(next.page || {}), type: "mfa_challenge" } };
    }
  }
  const session = next["oai-client-auth-session"] || {};
  const existing = [
    ...(Array.isArray(session.mfa_challenge_factors) ? session.mfa_challenge_factors : []),
    ...(Array.isArray(session.mfa_factors) ? session.mfa_factors : []),
  ];
  if (existing.some((f) => f?.factor_type === "totp" && typeof f.id === "string")) {
    return next;
  }
  let factorId = String(next?.page?.payload?.factor_id || "").trim();
  if (!factorId) {
    const cont = String(next?.continue_url || next?.page?.payload?.url || "");
    const m = /\/mfa-challenge\/([^/?#]+)/.exec(cont);
    if (m) factorId = m[1];
  }
  if (!factorId) return next;
  return {
    ...next,
    "oai-client-auth-session": {
      ...session,
      mfa_factors: [...existing, { factor_type: "totp", id: factorId }],
    },
  };
}

async function submitWorkspaceSelect(client, authBase, workspaceId, referer, helpers) {
  const result = await client.request("POST", `${authBase}/api/accounts/workspace/select`, {
    origin: authBase,
    referer: referer || `${authBase}/sign-in-with-chatgpt/codex/consent`,
    json: { workspace_id: workspaceId },
  });
  if ([301, 302, 303, 307, 308].includes(result.res.status) && result.location) {
    return { continue_url: result.location };
  }
  helpers.observeProtocolResponse(result);
  helpers.assertOk(result, `POST ${authBase}/api/accounts/workspace/select`);
  try {
    return JSON.parse(result.text);
  } catch {
    throw new Error(`Workspace select returned non-JSON HTTP ${result.res.status}`);
  }
}

export async function runDirectCodexOauth(client, options, helpers) {
  const {
    authBase,
    email,
    rl,
    password,
    totpSecret,
    codexClientId,
    codexRedirectUri,
  } = options;
  const {
    protocolDiagnostic,
    createSentinelHeaders,
    authJsonStep,
    getContinueUrl,
    verifyPassword,
    completeTotpMfaIfNeeded,
    completeAccountProfileIfNeeded,
    isPasswordLoginPage,
    isEmailVerificationPage,
    isAuthLoginPage,
    isLocalCallback,
    isPhoneBindingRequired,
    extractFirstSessionId,
    observeProtocolResponse,
    assertOk,
  } = helpers;

  protocolDiagnostic.mark("oauth_authorize");
  const codeVerifier = base64Url(crypto.randomBytes(48));
  const codeChallenge = base64Url(crypto.createHash("sha256").update(codeVerifier).digest());
  const state = base64Url(crypto.randomBytes(24));

  const buildAuthUrl = (includePromptLogin) => {
    const params = new URLSearchParams({
      response_type: "code",
      client_id: codexClientId,
      redirect_uri: codexRedirectUri,
      scope: "openid profile email offline_access",
      state,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      id_token_add_organizations: "true",
      codex_cli_simplified_flow: "true",
      originator: "codex_cli_rs",
    });
    if (includePromptLogin) params.set("prompt", "login");
    if (email) params.set("login_hint", email);
    return `${authBase}/oauth/authorize?${params.toString()}`;
  };

  const authOrigin = new URL(authBase).origin;
  let authPage = await client.follow(buildAuthUrl(true));
  if (isLocalCallback(authPage.finalUrl)) {
    return { callbackUrl: authPage.finalUrl, codeVerifier, state, workspaceId: null };
  }

  const deviceId = client.jar.value("oai-did", `${authBase}/`) || crypto.randomUUID();

  // Step 1: Submit email if landed on /log-in or /log-in-or-create-account
  const initialPath = safePathname(authPage.finalUrl, authBase);
  if (initialPath === "/log-in" || initialPath === "/log-in-or-create-account") {
    const curUrl = new URL(authPage.finalUrl);
    if (curUrl.origin !== authOrigin || curUrl.username || curUrl.password) {
      throw new Error("protocol_error");
    }
    const sentinelHeaders = await createSentinelHeaders(client, {
      authBase,
      deviceId,
      flow: "authorize_continue",
    });
    const { data: cont } = await authJsonStep(
      client,
      authBase,
      "POST",
      "/api/accounts/authorize/continue",
      { username: { kind: "email", value: email } },
      { referer: authPage.finalUrl, headers: sentinelHeaders },
    );
    const next = getContinueUrl(cont);
    if (!next) {
      throw new Error("protocol_error");
    }
    const target = new URL(next, authBase);
    if (target.origin !== authOrigin || target.username || target.password) {
      throw new Error("protocol_error");
    }
    // If OpenAI defaults to email-verification on a password+2FA account, switch straight to
    // /log-in/password BEFORE opening /email-verification so we avoid triggering an unnecessary email OTP.
    if (password && isEmailOtpPath(target.pathname)) {
      const switched = await client.follow(`${authBase}/log-in/password`, {
        referer: target.toString(),
      });
      if (isPasswordLoginPage(switched.finalUrl)) {
        authPage = switched;
      } else {
        protocolDiagnostic.mark("email_verification");
        throw new Error("email_otp_required");
      }
    } else {
      authPage = await client.follow(target.toString(), { referer: authPage.finalUrl });
    }
  }

  // Step 2: If OpenAI routed directly to email-verification on /oauth/authorize,
  // try switching once to the standard /log-in/password route with the same cookies.
  if (isEmailVerificationPage(authPage.finalUrl)) {
    const switched = await client.follow(`${authBase}/log-in/password`, {
      referer: authPage.finalUrl,
    });
    if (isPasswordLoginPage(switched.finalUrl)) {
      authPage = switched;
    } else {
      protocolDiagnostic.mark("email_verification");
      throw new Error("email_otp_required");
    }
  }

  if (isLocalCallback(authPage.finalUrl)) {
    return { callbackUrl: authPage.finalUrl, codeVerifier, state, workspaceId: null };
  }
  const entryPath = safePathname(authPage.finalUrl, authBase);
  if (isPhonePath(entryPath)) {
    throw new Error("phone_verification_required");
  }
  if (!isPasswordLoginPage(authPage.finalUrl)) {
    throw new Error(
      `UNEXPECTED_LOGIN_PAGE: Direct OAuth expected password page, received ${entryPath}`,
    );
  }

  // Step 3: Password + TOTP 2FA + optional account profile
  let current = await verifyPassword(client, {
    authBase,
    rl,
    deviceId,
    password,
    referer: authPage.finalUrl,
  });
  current = hydrateMfaPayloadIfNeeded(current, authBase);
  current = await completeTotpMfaIfNeeded(client, {
    authBase,
    rl,
    deviceId,
    payload: current,
    totpSecret,
    referer: authPage.finalUrl,
  });
  current = await completeAccountProfileIfNeeded(client, {
    authBase,
    deviceId,
    payload: current,
  });

  // Step 4: Follow post-auth OAuth transitions (workspace / consent / choose-account / callback)
  let selectedWorkspaceId = null;
  let workspaceSubmits = 0;
  let oauthResumeAttempted = false;
  let cachedPayloadWorkspaces = extractWorkspacesFromPayload(current);
  let referer = authPage.finalUrl;

  for (let hop = 0; hop < 12; hop += 1) {
    if (isPhoneBindingRequired(current)) {
      throw new Error("phone_verification_required");
    }

    const latestPayloadWorkspaces = extractWorkspacesFromPayload(current);
    if (latestPayloadWorkspaces.length > 0) {
      cachedPayloadWorkspaces = latestPayloadWorkspaces;
    }

    let nextUrl = getContinueUrl(current);
    if (nextUrl && isLocalCallback(nextUrl)) {
      return {
        callbackUrl: nextUrl,
        codeVerifier,
        state,
        workspaceId: selectedWorkspaceId,
      };
    }

    // Only submit workspace directly when there is no consent/workspace GET URL to open first.
    if (!nextUrl && workspaceSubmits < 2 && cachedPayloadWorkspaces.length > 0) {
      const wsId = pickPreferredWorkspaceId(cachedPayloadWorkspaces);
      if (wsId) {
        protocolDiagnostic.mark("workspace_select");
        selectedWorkspaceId = wsId;
        workspaceSubmits += 1;
        current = await submitWorkspaceSelect(
          client,
          authBase,
          wsId,
          `${authBase}/sign-in-with-chatgpt/codex/consent`,
          { observeProtocolResponse, assertOk },
        );
        continue;
      }
    }

    if (!nextUrl) {
      if (!oauthResumeAttempted) {
        oauthResumeAttempted = true;
        nextUrl = buildAuthUrl(false);
      } else {
        throw new Error("DIRECT_OAUTH_CONTINUATION_MISSING: Authenticated session returned no continue_url");
      }
    }

    const resolvedTarget = new URL(nextUrl, authBase).toString();
    if (isLocalCallback(resolvedTarget)) {
      return {
        callbackUrl: resolvedTarget,
        codeVerifier,
        state,
        workspaceId: selectedWorkspaceId,
      };
    }

    const followed = await client.follow(resolvedTarget, { referer });
    referer = followed.finalUrl;
    if (isLocalCallback(followed.finalUrl)) {
      return {
        callbackUrl: followed.finalUrl,
        codeVerifier,
        state,
        workspaceId: selectedWorkspaceId,
      };
    }

    const landedPath = safePathname(followed.finalUrl, authBase);
    if (isPhonePath(landedPath)) {
      throw new Error("phone_verification_required");
    }
    if (isEmailOtpPath(landedPath)) {
      protocolDiagnostic.mark("email_verification");
      throw new Error("email_otp_required");
    }

    if (isConsentOrWorkspacePath(landedPath)) {
      if (workspaceSubmits >= 2) {
        throw new Error(`WORKSPACE_SELECT_LOOP: Repeated consent page (${landedPath})`);
      }
      const html = followed.last?.text || "";
      const htmlWorkspaces = extractWorkspacesFromHtml(html);
      const cookieWorkspaces = extractWorkspacesFromCookies(client.jar.toJSON());
      const workspaces =
        htmlWorkspaces.length > 0
          ? htmlWorkspaces
          : cachedPayloadWorkspaces.length > 0
            ? cachedPayloadWorkspaces
            : cookieWorkspaces;
      const wsId = pickPreferredWorkspaceId(workspaces);
      if (!wsId) {
        throw new Error(
          `WORKSPACE_DISCOVERY_FAILED: Consent page (${landedPath}) contained no selectable workspace`,
        );
      }
      protocolDiagnostic.mark("workspace_select");
      selectedWorkspaceId = wsId;
      workspaceSubmits += 1;
      current = await submitWorkspaceSelect(
        client,
        authBase,
        wsId,
        followed.finalUrl,
        { observeProtocolResponse, assertOk },
      );
      continue;
    }

    const html = followed.last?.text || "";
    const sessionId = extractFirstSessionId(html);
    if (sessionId) {
      protocolDiagnostic.mark("session_select");
      const { data: selected } = await authJsonStep(
        client,
        authBase,
        "POST",
        "/api/accounts/session/select",
        { session_id: sessionId },
        { referer: followed.finalUrl },
      );
      current = selected;
      continue;
    }

    if (isOAuthTransitionUrl(followed.finalUrl, authBase)) {
      current = { continue_url: followed.finalUrl };
      continue;
    }

    if (isAuthLoginPage(followed.finalUrl)) {
      throw new Error(
        "CODEX_AUTH_LOGIN_REQUIRED: Direct Codex OAuth returned to login page after verification",
      );
    }

    throw new Error(`DIRECT_OAUTH_UNEXPECTED_PAGE: Stopped at ${landedPath}`);
  }

  throw new Error("DIRECT_OAUTH_TOO_MANY_STEPS: OAuth authorization exceeded maximum transitions");
}
