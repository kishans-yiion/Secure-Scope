const API_BASE = '/api/v1';

let csrfToken = '';
let activeCompanyId = '';

export function setApiContext(csrf: string, companyId: string) {
  csrfToken = csrf;
  activeCompanyId = companyId;
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (csrfToken && options.method && !['GET', 'HEAD'].includes(options.method)) {
    headers.set('x-csrf-token', csrfToken);
  }
  if (activeCompanyId) {
    headers.set('x-company-id', activeCompanyId);
  }

  const method = (options.method || 'GET').toUpperCase();
  const isSafeRead = method === 'GET' || method === 'HEAD';

  const doFetch = async (): Promise<Response> => {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 20000);
    try {
      return await fetch(`${API_BASE}${path}`, {
        ...options,
        headers,
        credentials: 'include',
        signal: options.signal ?? controller.signal,
      });
    } finally {
      clearTimeout(timeoutId);
    }
  };

  let res: Response;
  try {
    res = await doFetch();
    if (isSafeRead && res.status >= 500) {
      await new Promise((r) => setTimeout(r, 350));
      res = await doFetch();
      if (res.status >= 500) {
        await new Promise((r) => setTimeout(r, 700));
        res = await doFetch();
      }
    }
  } catch (err: any) {
    if (isSafeRead && err?.name !== 'AbortError') {
      await new Promise((r) => setTimeout(r, 400));
      try {
        res = await doFetch();
      } catch (retryErr: any) {
        if (retryErr?.name === 'AbortError') {
          throw new Error(`Request timed out after 20s (${path}). Ensure the API server is running on port 4000.`);
        }
        throw new Error(`Network error (${path}): unable to reach API server.`);
      }
    } else if (err?.name === 'AbortError') {
      throw new Error(`Request timed out after 20s (${path}). Ensure the API server is running on port 4000.`);
    } else {
      throw new Error(err?.message === 'Failed to fetch' ? `Network error (${path}): unable to reach API server.` : err?.message || 'Network error');
    }
  }

  const contentType = res.headers.get('content-type') || '';
  let data: any = {};
  if (contentType.includes('application/json')) {
    data = await res.json().catch(() => ({}));
  } else {
    const text = await res.text().catch(() => '');
    data = text ? { error: { message: text.slice(0, 200) } } : {};
  }
  if (!res.ok) {
    const msg = data?.error?.message || data?.message || `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data as T;
}
