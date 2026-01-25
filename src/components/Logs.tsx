import { Search, Zap, X, AlertCircle, Lock, Eye } from 'lucide-react';
import { useState, useEffect, useMemo } from 'react';
import ChainStatus from './ChainStatus';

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
  severity: 'info' | 'warning' | 'error' | 'critical';
  masked_full: string;
  summary: string;
  chained_hash?: string;
  redaction_count?: number;
  verdict?: Verdict;
}

const API_URL = 'http://localhost:8000';

const SAMPLE_LOGS = [
  {
    timestamp: new Date(Date.now() - 5000).toISOString(),
    source: 'SSH',
    severity: 'warning' as const,
    message: 'Failed login attempt from 192.168.1.100 for user=alice after 5 attempts',
    meta: { attempts: 5 }
  },
  {
    timestamp: new Date(Date.now() - 10000).toISOString(),
    source: 'SUDO',
    severity: 'info' as const,
    message: 'User admin (alice@company.com) executed: sudo passwd root',
    meta: { user: 'admin' }
  },
  {
    timestamp: new Date(Date.now() - 15000).toISOString(),
    source: 'PAYMENT',
    severity: 'critical' as const,
    message: 'Credit card 4111-1111-1111-1111 used for transaction from 10.45.32.18',
    meta: { amount: '$299.99' }
  },
  {
    timestamp: new Date(Date.now() - 20000).toISOString(),
    source: 'AUTH',
    severity: 'error' as const,
    message: 'Authentication failed for user=robert_smith from 203.45.67.89',
    meta: { method: 'password', ip: '203.45.67.89' }
  },
  {
    timestamp: new Date(Date.now() - 25000).toISOString(),
    source: 'FIREWALL',
    severity: 'critical' as const,
    message: 'Brute force attack detected: 1000 requests from 192.168.50.15 targeting admin@example.com',
    meta: { port: 22, attempts: 1000 }
  },
  {
    timestamp: new Date(Date.now() - 30000).toISOString(),
    source: 'SYSTEM',
    severity: 'warning' as const,
    message: 'Suspicious API request from sarah.johnson@external.org with user=dev_account',
    meta: { endpoint: '/api/users' }
  },
  {
    timestamp: new Date(Date.now() - 35000).toISOString(),
    source: 'DATABASE',
    severity: 'error' as const,
    message: 'Query timeout from 172.16.0.50 accessing user records for login=production_user',
    meta: { query: 'SELECT * FROM users' }
  },
  {
    timestamp: new Date(Date.now() - 40000).toISOString(),
    source: 'INTRUSION',
    severity: 'critical' as const,
    message: 'SQL injection attempt detected: 5555-6666-7777-8888 in query from 198.51.100.1',
    meta: { signature: 'SQL001' }
  },
];

function RedactedToken({ text }: { text: string }) {
  return (
    <span className="inline-block">
      <style>{`
        @keyframes redaction-glow {
          0%, 100% { text-shadow: 0 0 8px rgba(236, 72, 153, 0.4), 0 0 4px rgba(236, 72, 153, 0.2); }
          50% { text-shadow: 0 0 16px rgba(236, 72, 153, 0.6), 0 0 8px rgba(236, 72, 153, 0.4); }
        }
        .redaction-token {
          animation: redaction-glow 2s ease-in-out infinite;
        }
      `}</style>
      <code className="redaction-token bg-pink-500/30 text-pink-300 px-2 py-0.5 rounded text-xs font-mono border border-pink-500/40">
        {text}
      </code>
    </span>
  );
}

function MessageWithRedactions({ masked_message }: { masked_message: string }) {
  const parts = masked_message.split(/(<(?:IP|EMAIL|CC|USER):[a-f0-9]+>)/g);

  return (
    <p className="text-sm text-white break-words">
      {parts.map((part, i) => {
        if (/<(?:IP|EMAIL|CC|USER):[a-f0-9]+>/.test(part)) {
          return <RedactedToken key={i} text={part} />;
        }
        return part;
      })}
    </p>
  );
}

export default function Logs() {
  const [logs, setLogs] = useState<Log[]>([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [lastUpdate, setLastUpdate] = useState<Date | null>(null);
  const [expandedLog, setExpandedLog] = useState<string | null>(null);
  const [chainHash, setChainHash] = useState('');

  const fetchLogs = async () => {
    try {
      const headers: Record<string, string> = {};
      const apiKey = (import.meta.env.VITE_API_KEY as string | undefined);
      if (apiKey) headers['X-API-Key'] = apiKey;
      const response = await fetch(`${API_URL}/logs?limit=50`, { headers });
      const data = await response.json();
      setLogs(data.logs || []);
      console.log('fetched logs', (data.logs || []).length);
      setChainHash(data.chain_hash || '');
      setLastUpdate(new Date());
    } catch (error) {
      console.error('Failed to fetch logs:', error);
    }
  };

  useEffect(() => {
    // initial fetch to populate existing logs
    fetchLogs();

    // subscribe to server-sent events for live updates
    const es = new EventSource(`${API_URL}/events`);

    es.onmessage = (e: MessageEvent) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'log') {
          setLogs((prev) => {
            // avoid duplicate if already at front
            if (prev.length > 0 && prev[0].id === msg.data.id) return prev;
            return [msg.data, ...prev];
          });
          setLastUpdate(new Date());
        } else if (msg.type === 'chain_status') {
          setChainHash(msg.data.root || '');
        } else if (msg.type === 'alert') {
          // alert events can be handled (or forwarded) here; we simply log for now
          console.log('alert event', msg.data);
        }
      } catch (err) {
        console.error('SSE parse error', err);
      }
    };

    es.onerror = (err) => {
      console.error('SSE error', err);
      es.close();
    };

    return () => {
      es.close();
    };
  }, []);

  useEffect(() => {
    console.log('logs.length', logs.length);
    if (logs.length > 0) {
      console.log('logs.sample', logs.slice(0, 3).map((l) => ({ id: l.id, source: l.source, summary: l.summary }))); 
    }
  }, [logs]);

  const generateFakeLogs = async () => {
    setIsLoading(true);
    try {
      const logsToSend = SAMPLE_LOGS.slice(0, Math.floor(Math.random() * 5) + 5);
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      const apiKey = import.meta.env.VITE_API_KEY;
      if (apiKey) headers['X-API-Key'] = apiKey;

      const response = await fetch(`${API_URL}/ingest`, {
        method: 'POST',
        headers,
        body: JSON.stringify(logsToSend),
      });

      if (response.ok) {
        await fetchLogs();
      }
    } catch (error) {
      console.error('Failed to generate logs:', error);
    } finally {
      setIsLoading(false);
    }
  };

  
  const triggerSuspicious = async () => {
    setIsLoading(true);
    try {
      console.log('Calling:', `${API_URL}/api/test/suspicious`);
      const response = await fetch(`${API_URL}/api/test/suspicious`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      console.log('Response status:', response.status);
      if (response.ok) {
        const data = await response.json();
        console.log('Success:', data);
        setTimeout(() => fetchLogs(), 500);
      } else {
        const error = await response.text();
        console.error('Error:', response.status, error);
      }
    } catch (error) {
      console.error('Failed:', error);
    } finally {
      setIsLoading(false);
    }
  };

  const triggerTamper = async () => {
    setIsLoading(true);
    try {
      console.log('Calling:', `${API_URL}/api/test/tamper`);
      const response = await fetch(`${API_URL}/api/test/tamper`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });
      console.log('Response status:', response.status);
      if (response.ok) {
        const data = await response.json();
        console.log('Success:', data);
        setTimeout(() => fetchLogs(), 500);
      } else {
        const error = await response.text();
        console.error('Error:', response.status, error);
      }
    } catch (error) {
      console.error('Failed:', error);
    } finally {
      setIsLoading(false);
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'info':
        return { bg: 'bg-blue-500/20', border: 'border-blue-500/30', text: 'text-blue-400', dot: 'bg-blue-400' };
      case 'warning':
        return { bg: 'bg-yellow-500/20', border: 'border-yellow-500/30', text: 'text-yellow-400', dot: 'bg-yellow-400' };
      case 'error':
        return { bg: 'bg-red-500/20', border: 'border-red-500/30', text: 'text-red-400', dot: 'bg-red-400' };
      case 'critical':
        return { bg: 'bg-purple-500/20', border: 'border-purple-500/30', text: 'text-purple-400', dot: 'bg-purple-400' };
      default:
        return { bg: 'bg-cyan-500/20', border: 'border-cyan-500/30', text: 'text-cyan-400', dot: 'bg-cyan-400' };
    }
  };

const getVerdictBadge = (verdict?: Verdict) => {
  const v = verdict || { score: 0, label: 'normal' as const, explanation: '', indicators: [] };
  const pct = Math.round(v.score * 100);
  let bg = 'bg-green-600';
  let text = 'text-white';
  let border = 'border-green-600/40';

  if (v.label === 'suspicious' || v.score >= 0.78) {
    bg = 'bg-yellow-400';
    text = 'text-gray-900';
    border = 'border-yellow-400/40';
  }
  if (v.label === 'malicious' || v.score >= 0.91) {
    bg = 'bg-red-500';
    text = 'text-white';
    border = 'border-red-500/40';
  }

  return { pct, bg, text, border };
};

const filteredLogs = useMemo(() => {
  const term = searchTerm.trim().toLowerCase();
  if (!term) return logs;
  return logs.filter((log) => {
    const inMasked = (log.masked_full || '').toLowerCase().includes(term);
    const inSource = (log.source || '').toLowerCase().includes(term);
    const inSummary = (log.summary || '').toLowerCase().includes(term);
    const inVerdictExplanation = (log.verdict?.explanation || '').toLowerCase().includes(term);
    const inVerdictLabel = (log.verdict?.label || '').toLowerCase().includes(term);
    const inIndicators = (log.verdict?.indicators || []).join(' ').toLowerCase().includes(term);
    return inMasked || inSource || inSummary || inVerdictExplanation || inVerdictLabel || inIndicators;
  });
}, [logs, searchTerm]);

useEffect(() => {
  console.log('searchTerm', searchTerm);
}, [searchTerm]);

useEffect(() => {
  console.log('filteredLogs.length', filteredLogs.length);
  console.log('filteredLogs.ids', filteredLogs.map((l) => l.id).slice(0, 10));
}, [filteredLogs.length]);
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-gradient-to-r from-pink-500/20 to-purple-500/20 border border-pink-500/30 rounded-xl p-4 flex items-center gap-3">
          <Lock className="w-5 h-5 text-pink-400 flex-shrink-0" />
          <div>
            <p className="text-sm font-semibold text-pink-300">Privacy-Preserving Mode Active</p>
            <p className="text-xs text-pink-200/70">All personally identifiable information is automatically redacted and masked</p>
          </div>
        </div>
        <ChainStatus chainLength={logs.length} latestHash={chainHash} lastUpdate={lastUpdate} />
      </div>

      <div>
        <h2 className="text-3xl font-bold text-white mb-2">Live Logs</h2>
        <p className="text-gray-400">Real-time security event monitoring with automatic PII masking</p>
        {lastUpdate && (
          <p className="text-xs text-cyan-400/70 mt-1">Last updated: {lastUpdate.toLocaleTimeString()}</p>
        )}
      </div>

      <div className="flex gap-4">
        <div className="flex-1 relative">
          <Search className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-gray-400" />

          <input
            type="text"
            placeholder="Search masked logs..."
            value={searchTerm}
            onChange={(e) => {
              console.log('onChange value', e.target.value);
              setSearchTerm(e.target.value);
            }}
            className="w-full pl-12 pr-12 py-3 bg-gray-900/50 backdrop-blur-xl border border-cyan-500/20 rounded-xl text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-cyan-500 focus:shadow-lg transition-all"
          />

          {searchTerm && (
            <button
              type="button"
              onClick={() => setSearchTerm('')}
              className="absolute right-3 top-1/2 -translate-y-1/2 w-8 h-8 rounded-md bg-gray-800/40 hover:bg-gray-700/50 flex items-center justify-center text-gray-300"
              aria-label="Clear search"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={generateFakeLogs}
            disabled={isLoading}
            className="px-6 py-3 bg-gradient-to-r from-cyan-500/20 to-blue-500/20 hover:from-cyan-500/30 hover:to-blue-500/30 border border-cyan-500/30 rounded-xl text-cyan-400 font-medium transition-all flex items-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Zap className="w-5 h-5" />
            {isLoading ? 'Generating...' : 'Generate Logs'}
          </button>

          <button
            onClick={async () => {
              const headers: Record<string, string> = { 'Content-Type': 'application/json' };
              const apiKey = (import.meta.env.VITE_API_KEY as string | undefined);
              if (apiKey) headers['X-API-Key'] = apiKey;
              try {
                const res = await fetch(`${API_URL}/api/test/suspicious`, { method: 'POST', headers });
                if (res.ok) {
                  await fetchLogs();
                }
              } catch (err) {
                console.error('Trigger suspicious failed', err);
              }
            }}
            className="px-4 py-3 bg-gradient-to-r from-yellow-500/20 to-red-500/20 border border-yellow-500/30 rounded-xl text-yellow-300 font-medium hover:from-yellow-500/30 hover:to-red-500/30"
          >
            Trigger Suspicious Command
          </button>

          <button
            onClick={async () => {
              const headers: Record<string, string> = { 'Content-Type': 'application/json' };
              const apiKey = (import.meta.env.VITE_API_KEY as string | undefined);
              if (apiKey) headers['X-API-Key'] = apiKey;
              try {
                const res = await fetch(`${API_URL}/api/test/tamper`, { method: 'POST', headers });
                if (res.ok) {
                  await fetchLogs();
                }
              } catch (err) {
                console.error('Trigger tamper failed', err);
              }
            }}
            className="px-4 py-3 bg-gradient-to-r from-red-500/20 to-purple-500/20 border border-red-500/30 rounded-xl text-red-300 font-medium hover:from-red-500/30 hover:to-purple-500/30"
          >
            Trigger Tamper Attack
          </button>
        </div>
      </div>

      <div className="space-y-3 max-h-[calc(100vh-450px)] overflow-y-auto pr-2">
        {filteredLogs.length > 0 ? (
          filteredLogs.map((log, index) => {
            const colors = getSeverityColor(log.severity);
            const isExpanded = expandedLog === log.id;
            return (
              <div
                key={log.id}
                className="animate-in fade-in slide-in-from-top-2 duration-300"
                style={{
                  animationDelay: `${index * 30}ms`,
                }}
              >
                <div className={`${colors.bg} backdrop-blur-xl border ${colors.border} rounded-xl p-4 hover:border-opacity-60 transition-all duration-300 group cursor-pointer`}>
                  <div className="flex items-start gap-4">
                    <div className={`w-3 h-3 rounded-full ${colors.dot} shadow-lg mt-1.5 flex-shrink-0 animate-pulse`} />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-start justify-between gap-4 mb-3">
                        <div className="flex-1">
                          <div className="flex items-center gap-2 mb-2">
                            <span className={`text-sm font-bold ${colors.text}`}>{log.severity.toUpperCase()}</span>
                            <span className="text-xs text-gray-500">• {log.source}</span>
                            {log.redaction_count && log.redaction_count > 0 && (
                              <span className="text-xs text-pink-400">• {log.redaction_count} PII redacted</span>
                            )}
                          </div>
                          <MessageWithRedactions masked_message={log.masked_full} />
                        </div>
                        <div className="text-right flex-shrink-0">
                          <div className="flex items-center justify-end gap-3">
                            {/* Verdict badge */}
                            <div
                              title={log.verdict ? `${log.verdict.explanation}${log.verdict.indicators && log.verdict.indicators.length ? ' • Indicators: ' + log.verdict.indicators.join(', ') : ''}` : 'No verdict'}
                              className="flex items-center"
                            >
                              {(() => {
                                const vb = getVerdictBadge(log.verdict);
                                return (
                                  <div className={`w-9 h-9 rounded-full flex items-center justify-center text-xs font-semibold ${vb.bg} ${vb.text} border ${vb.border} shadow-md transform transition-all duration-200 hover:scale-105`}>
                                    {vb.pct}%
                                  </div>
                                );
                              })()}
                            </div>
                            <p className="text-xs text-gray-500">{new Date(log.timestamp).toLocaleTimeString()}</p>
                          </div>

                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              setExpandedLog(isExpanded ? null : log.id);
                            }}
                            className="text-xs mt-1 text-cyan-400 hover:text-cyan-300 transition-colors flex items-center gap-1"
                          >
                            <Eye className="w-3 h-3" />
                            {isExpanded ? 'Hide' : 'Summary'}
                          </button>
                        </div>
                      </div>

                      {isExpanded && (
                        <div className="mt-3 pt-3 border-t border-gray-700/50 animate-in fade-in duration-200">
                          <div className="bg-gray-800/50 rounded-lg p-3">
                            <p className="text-xs text-gray-400 font-semibold mb-2">Semantic Summary:</p>
                            <p className="text-sm text-gray-300">{log.summary}</p>
                            {log.verdict && (
                              <div className="mt-3 bg-gray-900/30 border border-gray-800/30 rounded p-3">
                                <p className="text-xs text-gray-400 mb-1">AI Verdict: <span className="font-semibold text-sm text-white">{`${Math.round(log.verdict.score * 100)}% ${log.verdict.label}`}</span></p>
                                <p className="text-xs text-yellow-200">{log.verdict.explanation}</p>
                                {log.verdict.indicators && log.verdict.indicators.length > 0 && (
                                  <p className="text-xs text-yellow-100/90 mt-2">Indicators: {log.verdict.indicators.join(', ')}</p>
                                )}
                              </div>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            );
          })
        ) : logs.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-12 text-gray-400">
            <AlertCircle className="w-12 h-12 mb-3 opacity-30" />
            <p>No logs to display</p>
            <p className="text-sm mt-1">Click "Generate Logs" to create sample data with sensitive information</p>
          </div>
        ) : searchTerm ? (
          <div className="flex flex-col items-center justify-center py-12 text-gray-400">
            <AlertCircle className="w-12 h-12 mb-3 opacity-20" />
            <p>No logs match "{searchTerm}"</p>
            <p className="text-sm mt-1">Try a different search term or clear the filter</p>
          </div>
        ) : (
          <div className="flex flex-col items-center justify-center py-12 text-gray-400">
            <AlertCircle className="w-12 h-12 mb-3 opacity-20" />
            <p>No results</p>
            <p className="text-sm mt-1">Try a different search term or clear the filter</p>
          </div>
        )}
      </div>
    </div>
  );
}







