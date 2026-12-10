// API client & session utilities for Satark AI

const TOKEN_KEY = "satark_ai_token";
const GUEST_KEY = "satark_ai_guest_id";
const PROFILE_KEY = "satark_ai_guest_profile";

export function getGuestId() {
  let gid = localStorage.getItem(GUEST_KEY);
  if (!gid) {
    gid = Math.random().toString(36).slice(2) + Date.now().toString(36);
    localStorage.setItem(GUEST_KEY, gid);
  }
  return gid;
}

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || "";
}

export function setToken(token) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

export function getStoredProfile() {
  return localStorage.getItem(PROFILE_KEY) || "general_user";
}

export function setStoredProfile(profileType) {
  localStorage.setItem(PROFILE_KEY, profileType);
}

export async function apiRequest(path, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = getToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  headers.set("X-Guest-Id", getGuestId());

  const isFormData = options.body instanceof FormData;
  if (!isFormData && options.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(path, {
    ...options,
    headers,
  });

  const contentType = res.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await res.json() : await res.text();

  if (!res.ok) {
    const msg =
      (data && typeof data === "object" && (data.detail || data.message)) ||
      (typeof data === "string" && data) ||
      `Request failed (${res.status})`;
    throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
  }
  return data;
}
