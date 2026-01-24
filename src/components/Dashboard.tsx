import { Activity, Lock, TrendingUp, AlertCircle } from 'lucide-react';
import { useEffect, useState } from 'react';

export default function Dashboard() {
  const API_URL = '/api';
  const [totalLogs, setTotalLogs] = useState<number>(0);
  const [totalAnalyzed, setTotalAnalyzed] = useState<number>(0);
  const [totalAlerts, setTotalAlerts] = useState<number>(0);
  const [redactedCount, setRedactedCount] = useState<number>(0);
  const [chainLength, setChainLength] = useState<number>(0);
  const [latestRoot, setLatestRoot] = useState<string>('');
  const [chainValid, setChainValid] = useState<boolean>(true);

  const stats = [
    {
      label: 'Total Logs',
      value: totalLogs.toLocaleString(),
      info: '',
      icon: Activity,
      color: 'cyan',
    },
    {
      label: 'Security Events',
      value: totalAlerts.toLocaleString(),
      info: '',
      icon: Lock,
      color: 'blue',
    },
    {
      label: 'Analysis Complete',
      value: totalLogs > 0 ? `${Math.round((totalAnalyzed / totalLogs) * 100)}%` : '0%',
      info: '',
      icon: TrendingUp,
      color: 'emerald',
    },
    {
      label: 'Redacted PII',
      value: redactedCount.toLocaleString(),
      info: '',
      icon: AlertCircle,
      color: 'amber',
    },
  ];

  const fetchStats = async () => {
    try {
      const headers: Record<string, string> = {};
      const apiKey = (import.meta.env.VITE_API_KEY as string | undefined);
      if (apiKey) headers['X-API-Key'] = apiKey;
      const res = await fetch(`${API_URL}/stats`, { headers });
      if (!res.ok) return;
      const data = await res.json();
      setTotalLogs(data.total_logs || 0);
      setTotalAnalyzed(data.total_analyzed || 0);
      setTotalAlerts(data.total_alerts || 0);
      setRedactedCount(data.redacted_count || 0);
      setChainLength(data.chain_length || 0);
      setLatestRoot(data.latest_root || '');
      setChainValid(Boolean(data.chain_valid));
    } catch (err) {
      console.error('Failed to fetch stats', err);
    }
  };

  useEffect(() => {
    // initial stats fetch and live updates
    fetchStats();
    const es = new EventSource(`${API_URL}/events`);
    es.onmessage = async (e: MessageEvent) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'log' || msg.type === 'alert' || msg.type === 'chain_status') {
          await fetchStats();
        }
      } catch (err) {
        console.error('SSE parse error', err);
      }
    };
    es.onerror = () => es.close();
    return () => es.close();
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-3xl font-bold text-white mb-2">
          Secure Logging Framework
        </h2>
        <p className="text-gray-400">
          Real-time monitoring and analysis for LLM security
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        {stats.map((stat, index) => {
          const Icon = stat.icon;
          return (
            <div
              key={index}
              className="relative group"
            >
              <div className="absolute inset-0 bg-gradient-to-br from-cyan-500/20 to-blue-500/20 rounded-2xl blur-xl opacity-0 group-hover:opacity-100 transition-opacity duration-500" />
              <div className="relative bg-gray-900/50 backdrop-blur-xl border border-cyan-500/20 rounded-2xl p-6 hover:border-cyan-500/40 transition-all duration-300">
                <div className="flex items-start justify-between mb-4">
                  <div className={`w-12 h-12 rounded-xl bg-gradient-to-br from-${stat.color}-400/20 to-${stat.color}-600/20 flex items-center justify-center border border-${stat.color}-500/30`}>
                    <Icon className={`w-6 h-6 text-${stat.color}-400`} />
                  </div>
                </div>
                <div>
                  <p className="text-2xl font-bold text-white mb-1">{stat.value}</p>
                  <p className="text-sm text-gray-400">{stat.label}</p>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="relative group">
          <div className="absolute inset-0 bg-gradient-to-br from-cyan-500/10 to-blue-500/10 rounded-2xl blur-xl opacity-0 group-hover:opacity-100 transition-opacity duration-500" />
          <div className="relative bg-gray-900/50 backdrop-blur-xl border border-cyan-500/20 rounded-2xl p-6 hover:border-cyan-500/40 transition-all duration-300">
            <h3 className="text-xl font-bold text-white mb-4">Recent Activity</h3>
            <div className="space-y-3">
              {[...Array(5)].map((_, i) => (
                <div key={i} className="flex items-center gap-4 p-3 rounded-lg bg-gray-800/30 border border-gray-700/50 hover:border-cyan-500/30 transition-colors">
                  <div className="w-2 h-2 rounded-full bg-cyan-400 shadow-lg shadow-cyan-400/50" />
                  <div className="flex-1">
                    <p className="text-sm text-white font-medium">Security scan completed</p>
                    <p className="text-xs text-gray-500">2 minutes ago</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="relative group">
          <div className="absolute inset-0 bg-gradient-to-br from-cyan-500/10 to-blue-500/10 rounded-2xl blur-xl opacity-0 group-hover:opacity-100 transition-opacity duration-500" />
          <div className="relative bg-gray-900/50 backdrop-blur-xl border border-cyan-500/20 rounded-2xl p-6 hover:border-cyan-500/40 transition-all duration-300">
            <h3 className="text-xl font-bold text-white mb-4">System Health</h3>
            <div className="space-y-4">
              {[
                { label: 'API Response Time', value: 45, status: 'Excellent' },
                { label: 'Database Performance', value: 92, status: 'Good' },
                { label: 'Security Score', value: 98, status: 'Excellent' },
              ].map((metric, i) => (
                <div key={i} className="space-y-2">
                  <div className="flex justify-between text-sm">
                    <span className="text-gray-400">{metric.label}</span>
                    <span className="text-cyan-400 font-medium">{metric.status}</span>
                  </div>
                  <div className="h-2 bg-gray-800 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-cyan-500 to-blue-500 rounded-full shadow-lg shadow-cyan-500/50 transition-all duration-1000"
                      style={{ width: `${metric.value}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
