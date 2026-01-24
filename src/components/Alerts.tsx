import { useEffect, useState } from 'react';
import { AlertTriangle } from 'lucide-react';

interface Verdict {
  score: number;
  label: 'normal' | 'suspicious' | 'malicious';
  explanation: string;
  indicators: string[];
}

interface AlertItem {
  id: string;
  timestamp: string;
  source: string;
  severity: string;
  summary: string;
  masked_full: string;
  verdict?: Verdict;
}

const API_URL = '/api';

export default function Alerts() {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);

  const fetchAlerts = async () => {
    try {
      const headers: Record<string, string> = {};
      const apiKey = (import.meta.env.VITE_API_KEY as string | undefined);
      if (apiKey) headers['X-API-Key'] = apiKey;
      const res = await fetch(`${API_URL}/alerts`, { headers });
      const data = await res.json();
      setAlerts(data.alerts || []);
    } catch (e) {
      console.error('Failed to fetch alerts', e);
    }
  };

  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    fetchAlerts();
    const es = new EventSource(`${API_URL}/events`);
    es.onmessage = (e: MessageEvent) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'alert') {
          setAlerts((prev) => {
            if (prev.length > 0 && prev[0].id === msg.data.id) return prev;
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

  const downloadForensicBundle = async () => {
    try {
      const headers: Record<string, string> = {};
      const apiKey = (import.meta.env.VITE_API_KEY as string | undefined);
      if (apiKey) headers['X-API-Key'] = apiKey;

      const res = await fetch(`${API_URL}/export/forensic`, { headers });
      if (!res.ok) throw new Error(`Export failed: ${res.status}`);
      const blob = await res.blob();

      const cd = res.headers.get('Content-Disposition');
      let filename = 'forensic-export.zip';
      if (cd) {
        const match = cd.match(/filename=\"?([^\";]+)/);
        if (match) filename = match[1];
      }

      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);

      setToast('Signed forensic bundle downloaded');
      setTimeout(() => setToast(null), 3000);
    } catch (err) {
      console.error('Failed to download forensic bundle', err);
      setToast('Failed to download forensic bundle');
      setTimeout(() => setToast(null), 3000);
    }
  };


  return (
    <div className="space-y-6">
      <style>{`
        @keyframes pulse-border {
          0% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.15); }
          70% { box-shadow: 0 0 0 10px rgba(239, 68, 68, 0); }
          100% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
        }
      `}</style>

      <div className="flex items-center justify-between gap-4">
        <div>
          <h2 className="text-3xl font-bold text-white mb-2">Security Alerts</h2>
          <p className="text-gray-400">High-risk logs detected by AI Anomaly Detection</p>
        </div>
        <div>
          <button
            onClick={downloadForensicBundle}
            className="px-3 py-2 bg-gradient-to-r from-green-500/20 to-cyan-500/20 border border-green-400/20 rounded-lg text-green-300 text-sm font-medium hover:from-green-500/30 hover:to-cyan-500/30"
          >
            Download Signed Forensic Bundle
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {alerts.length === 0 ? (
          <div className="col-span-full bg-gray-900/40 border border-gray-800/40 rounded-xl p-6 text-gray-400 text-center">
            <AlertTriangle className="w-12 h-12 mx-auto mb-3 text-red-500/80" />
            <p>No active high-risk alerts</p>
            <p className="text-sm mt-1">Generating or ingesting logs will populate this view.</p>
          </div>
        ) : (
          alerts.map((a) => (
            <div
              key={a.id}
              className="rounded-xl p-4 bg-gradient-to-br from-gray-900/20 to-gray-900/10 border border-red-600/20"
              style={{ animation: 'pulse-border 2.5s infinite' }}
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-sm font-semibold text-white">{a.source} • <span className="text-xs text-gray-400">{new Date(a.timestamp).toLocaleString()}</span></div>
                  <div className="mt-2 text-sm text-gray-200">{a.summary}</div>
                </div>
                <div className="text-right">
                  <div className="text-xs text-red-400 font-semibold">{a.verdict ? `${Math.round(a.verdict.score * 100)}% ${a.verdict.label}` : '—'}</div>
                </div>
              </div>

              {a.verdict && (
                <div className="mt-3 text-sm text-gray-300">
                  <div className="font-medium text-sm text-red-200">{a.verdict.explanation}</div>
                  {a.verdict.indicators && a.verdict.indicators.length > 0 && (
                    <div className="mt-2 text-xs text-yellow-200">Indicators: {a.verdict.indicators.join(', ')}</div>
                  )}
                </div>
              )}
            </div>
          ))
        )}
      </div>
      {toast && (
        <div className="fixed top-4 right-4 bg-green-600 text-white px-4 py-2 rounded shadow z-50">{toast}</div>
      )}
    </div>
  );
}
