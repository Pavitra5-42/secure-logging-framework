import { Search, Zap, AlertCircle, Lock, Eye } from 'lucide-react';
import { useState, useEffect } from 'react';
import ChainStatus from './ChainStatus';

interface Log {
  id: string;
  timestamp: string;
  source: string;
  severity: 'info' | 'warning' | 'error' | 'critical';
  masked_full: string;
  summary: string;
  chained_hash?: string;
  redaction_count?: number;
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
      const response = await fetch(`${API_URL}/logs?limit=50`);
      const data = await response.json();
      setLogs(data.logs || []);
      setChainHash(data.chain_hash || '');
      setLastUpdate(new Date());
    } catch (error) {
      console.error('Failed to fetch logs:', error);
    }
  };

  useEffect(() => {
    fetchLogs();
    const interval = setInterval(fetchLogs, 2000);
    return () => clearInterval(interval);
  }, []);

  const generateFakeLogs = async () => {
    setIsLoading(true);
    try {
      const logsToSend = SAMPLE_LOGS.slice(0, Math.floor(Math.random() * 5) + 5);
      const response = await fetch(`${API_URL}/ingest`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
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

  const filteredLogs = logs.filter(
    (log) =>
      log.masked_full.toLowerCase().includes(searchTerm.toLowerCase()) ||
      log.source.toLowerCase().includes(searchTerm.toLowerCase()) ||
      log.summary.toLowerCase().includes(searchTerm.toLowerCase())
  );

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
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full pl-12 pr-4 py-3 bg-gray-900/50 backdrop-blur-xl border border-cyan-500/20 rounded-xl text-white placeholder-gray-500 focus:outline-none focus:border-cyan-500/50 transition-colors"
          />
        </div>
        <button
          onClick={generateFakeLogs}
          disabled={isLoading}
          className="px-6 py-3 bg-gradient-to-r from-cyan-500/20 to-blue-500/20 hover:from-cyan-500/30 hover:to-blue-500/30 border border-cyan-500/30 rounded-xl text-cyan-400 font-medium transition-all flex items-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          <Zap className="w-5 h-5" />
          {isLoading ? 'Generating...' : 'Generate Logs'}
        </button>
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
                          <p className="text-xs text-gray-500">{new Date(log.timestamp).toLocaleTimeString()}</p>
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
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            );
          })
        ) : (
          <div className="flex flex-col items-center justify-center py-12 text-gray-400">
            <AlertCircle className="w-12 h-12 mb-3 opacity-30" />
            <p>No logs to display</p>
            <p className="text-sm mt-1">Click "Generate Logs" to create sample data with sensitive information</p>
          </div>
        )}
      </div>
    </div>
  );
}
