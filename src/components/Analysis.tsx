import { Brain } from 'lucide-react';
import { useEffect, useState } from 'react';

interface Verdict {
  score: number;
  label: 'normal' | 'suspicious' | 'malicious';
  explanation: string;
  indicators: string[];
}

interface Log {
  id: string;
  timestamp: string;
  source: string;
  severity: string;
  summary: string;
  masked_full: string;
  verdict?: Verdict;
}

const API_URL = '/api';

export default function Analysis() {
  const [logs, setLogs] = useState<Log[]>([]);

  const fetchLogs = async () => {
    try {
      const headers: Record<string, string> = {};
      const apiKey = (import.meta.env.VITE_API_KEY as string | undefined);
      if (apiKey) headers['X-API-Key'] = apiKey;
      const res = await fetch(`${API_URL}/logs?limit=100`, { headers });
      const data = await res.json();
      setLogs(data.logs || []);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    fetchLogs();
    const es = new EventSource(`${API_URL}/events`);
    es.onmessage = (e: MessageEvent) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'log') {
          setLogs((prev) => {
            if (prev.length && prev[0].id === msg.data.id) return prev;
            return [msg.data, ...prev];
          });
        }
      } catch (err) {
        console.error('SSE parse error', err);
      }
    };
    es.onerror = () => es.close();
    return () => es.close();
  }, []);

  const sorted = [...logs].sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-3xl font-bold text-white mb-2">Security Analysis</h2>
        <p className="text-gray-400">Threat timeline and verdicts from the local rule-based detector</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-gray-900/50 border border-cyan-500/10 rounded-2xl p-6">
          <h3 className="text-xl font-semibold text-white mb-3">Recent Verdicts</h3>
          <div className="space-y-3 max-h-[60vh] overflow-y-auto pr-2">
            {sorted.slice(0, 30).map((log) => (
              <div key={log.id} className="p-3 rounded-xl border border-gray-800/40 bg-gradient-to-br from-gray-900/30 to-gray-900/10 flex items-start gap-3">
                <div className={`p-3 rounded-lg ${log.verdict && log.verdict.label !== 'normal' ? 'bg-yellow-500/10 ring-2 ring-yellow-400/10' : 'bg-cyan-900/5'}`}>
                  <Brain className={`w-6 h-6 ${log.verdict && log.verdict.label !== 'normal' ? 'text-yellow-300 animate-pulse' : 'text-cyan-300'}`} />
                </div>
                <div className="flex-1">
                  <div className="flex items-center justify-between">
                    <div className="text-sm text-gray-300 font-medium">{log.source} • {new Date(log.timestamp).toLocaleString()}</div>
                    <div className="text-xs text-gray-400">{log.verdict ? `${Math.round(log.verdict.score * 100)}% ${log.verdict.label}` : 'No verdict'}</div>
                  </div>
                  <div className="mt-2 text-sm text-gray-300">{log.summary}</div>
                  {log.verdict && log.verdict.indicators && log.verdict.indicators.length > 0 && (
                    <div className="mt-2 text-xs text-yellow-300">Indicators: {log.verdict.indicators.join(', ')}</div>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-gray-900/50 border border-cyan-500/10 rounded-2xl p-6">
          <h3 className="text-xl font-semibold text-white mb-3">Timeline</h3>
          <div className="space-y-4 max-h-[60vh] overflow-y-auto pr-2">
            {sorted.slice(0, 30).map((log) => (
              <div key={log.id} className="flex items-start gap-4">
                <div className="flex flex-col items-center text-xs text-gray-400 min-w-[64px]">
                  <div className="font-semibold">{new Date(log.timestamp).toLocaleTimeString()}</div>
                  <div className="mt-2 w-2 h-2 rounded-full" style={{ background: log.verdict ? (log.verdict.label === 'malicious' ? '#ef4444' : log.verdict.label === 'suspicious' ? '#f59e0b' : '#10b981') : '#94a3b8' }} />
                </div>
                <div className="flex-1 border-l border-dashed border-gray-800/40 pl-4">
                  <div className="text-sm text-gray-300 font-medium">{log.source} — <span className="text-xs text-gray-400">{log.summary}</span></div>
                  <div className="mt-1 text-xs text-gray-400">Verdict: {log.verdict ? `${Math.round(log.verdict.score * 100)}% ${log.verdict.label}` : 'none'}</div>
                  {log.verdict && log.verdict.indicators && log.verdict.indicators.length > 0 && (
                    <div className="mt-2 text-xs text-yellow-200">Indicators: {log.verdict.indicators.join(', ')}</div>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
