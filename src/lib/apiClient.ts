let csrfToken = '';

export function setCsrfToken(token: string): void {
  csrfToken = token;
}

export function clearCsrfToken(): void {
  csrfToken = '';
}

export async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const method = (init.method ?? 'GET').toUpperCase();
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && csrfToken) {
    headers.set('X-CSRF-Token', csrfToken);
  }

  const response = await fetch(input, { ...init, credentials: 'same-origin', headers });
  if (response.status === 401 && typeof window !== 'undefined') {
    clearCsrfToken();
    window.dispatchEvent(new Event('wafbot:session-expired'));
  }
  return response;
}
