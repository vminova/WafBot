import { useState } from 'react';
import { LockKeyhole, Shield } from 'lucide-react';
import { setCsrfToken } from '../lib/apiClient.ts';

interface LoginViewProps {
  configured: boolean;
  onAuthenticated: (username: string) => void;
}

export function LoginView({ configured, onAuthenticated }: LoginViewProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = (await response.json()) as { csrfToken?: string; username?: string; error?: string };
      if (!response.ok || !data.csrfToken) {
        throw new Error(data.error || `Falha na autenticação (HTTP ${response.status}).`);
      }
      setCsrfToken(data.csrfToken);
      setPassword('');
      onAuthenticated(data.username ?? username);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Não foi possível iniciar sessão.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-50 px-4 py-10 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <section className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-8 shadow-xl shadow-slate-900/5 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-8 flex items-center gap-3">
          <div className="rounded-xl bg-slate-900 p-3 text-white dark:bg-sky-600">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <h1 className="font-display text-xl font-bold">WafBot</h1>
            <p className="text-sm text-slate-500 dark:text-slate-400">Acesso administrativo</p>
          </div>
        </div>

        {!configured ? (
          <div role="alert" className="rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
            A autenticação ainda não foi configurada neste servidor. Configure a conta administrativa no servidor para habilitar o acesso.
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-5">
            <div>
              <label htmlFor="admin-username" className="mb-1.5 block text-sm font-medium">Utilizador</label>
              <input
                id="admin-username"
                name="username"
                type="text"
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                required
                maxLength={128}
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm outline-none transition focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 dark:border-slate-700 dark:bg-slate-950"
              />
            </div>
            <div>
              <label htmlFor="admin-password" className="mb-1.5 block text-sm font-medium">Palavra-passe</label>
              <input
                id="admin-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                maxLength={1024}
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm outline-none transition focus:border-sky-500 focus:ring-2 focus:ring-sky-500/20 dark:border-slate-700 dark:bg-slate-950"
              />
            </div>
            {error && <p role="alert" className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-950/40 dark:text-red-300">{error}</p>}
            <button
              type="submit"
              disabled={busy}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-slate-800 disabled:cursor-wait disabled:opacity-60 dark:bg-sky-600 dark:hover:bg-sky-500"
            >
              <LockKeyhole className="h-4 w-4" />
              {busy ? 'A validar…' : 'Iniciar sessão'}
            </button>
          </form>
        )}
        <p className="mt-6 text-center text-xs text-slate-500 dark:text-slate-400">Painel privado. As tentativas falhadas são limitadas.</p>
      </section>
    </main>
  );
}
