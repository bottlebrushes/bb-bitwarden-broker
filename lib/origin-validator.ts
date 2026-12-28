export function normalizeOrigin(raw: string): string {
  if (!raw || typeof raw !== "string") {
    throw new Error("Target must be a non-empty string.");
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`Invalid URL '${raw}'. Supply a valid HTTPS origin (e.g. https://us.posthog.com).`);
  }
  if (url.protocol !== "https:") {
    throw new Error(`Invalid protocol '${url.protocol}'. Only https: origins are supported.`);
  }
  if (url.username || url.password) {
    throw new Error("Origin must not include embedded credentials.");
  }
  if (url.search || url.hash) {
    throw new Error("Origin must not include search query or hash fragment.");
  }
  if (url.pathname !== "" && url.pathname !== "/") {
    throw new Error("Supply only the origin root (e.g. https://us.posthog.com), not a specific path.");
  }
  return url.origin;
}

export function isValidOrigin(raw: string): boolean {
  try {
    normalizeOrigin(raw);
    return true;
  } catch {
    return false;
  }
}

export function isUrlLike(raw: string): boolean {
  if (!raw || typeof raw !== "string") return false;
  const trimmed = raw.trim().toLowerCase();
  return trimmed.startsWith("http://") || trimmed.startsWith("https://") || trimmed.startsWith("//");
}

export function isOriginMatch(candidateUri: string, targetOrigin: string): boolean {
  try {
    const target = new URL(targetOrigin);
    const targetHost = target.hostname.toLowerCase();

    // candidateUri might be a full URL, hostname, or domain
    let candHost: string;
    if (candidateUri.includes("://")) {
      candHost = new URL(candidateUri).hostname.toLowerCase();
    } else {
      const parts = candidateUri.split("/")[0]?.split("?")[0]?.split("#")[0];
      candHost = (parts || "").toLowerCase();
    }

    if (candHost === targetHost) return true;
    if (targetHost.endsWith(`.${candHost}`)) return true;
    if (candHost.endsWith(`.${targetHost}`)) return true;

    const candParts = candHost.split(".");
    const targetParts = targetHost.split(".");
    if (candParts.length >= 2 && targetParts.length >= 2) {
      const candBase = candParts.slice(-2).join(".");
      const targetBase = targetParts.slice(-2).join(".");
      if (candBase === targetBase) return true;
    }
    return false;
  } catch {
    return false;
  }
}
