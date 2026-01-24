import { Shield, CheckCircle, XCircle, Zap } from 'lucide-react';
import { useState, useEffect } from 'react';

interface Snapshot {
  timestamp: string;
  root_hash: string;
  batch_range: number[];
  batch_hash: string;
  log_count: number;
}

interface VerifyResponse {
  valid: boolean;
  message: string;
  chain_length: number;
  snapshot_hash: string;
}

const API_URL = '/api';

export default function Auditor() {
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [verifyResults, setVerifyResults] = useState<Map<number, VerifyResponse>>(new Map());

  const fetchSnapshots = async () => {
    try {
      const headers: Record<string, string> = {};
      const apiKey = (import.meta.env.VITE_API_KEY as string | undefined);
      if (apiKey) headers['X-API-Key'] = apiKey;
      const response = await fetch(`${API_URL}/snapshots`, { headers });
      const data = await response.json();
      setSnapshots(data.snapshots || []);
    } catch (error) {
      console.error('Failed to fetch snapshots:', error);
    } finally {
      setIsLoading(false);
    }
  };

  const verifySnapshot = async (index: number, snapshot: Snapshot) => {
    try {
      const [from, to] = snapshot.batch_range;
      const headers: Record<string, string> = {};
      const apiKey = (import.meta.env.VITE_API_KEY as string | undefined);
      if (apiKey) headers['X-API-Key'] = apiKey;
      const response = await fetch(`${API_URL}/verify?from_idx=${from}&to_idx=${to}`, { headers });
      const data = await response.json();
      setVerifyResults(new Map(verifyResults.set(index, data)));
    } catch (error) {
      console.error('Failed to verify snapshot:', error);
    }
  };

  useEffect(() => {
    fetchSnapshots();
    const es = new EventSource(`${API_URL}/events`);

    es.onmessage = async (e: MessageEvent) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === 'chain_status') {
          // fetch latest snapshots when chain status changes
          await fetchSnapshots();
          setVerifyResults(new Map());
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
      <div className="bg-gradient-to-r from-blue-500/20 to-cyan-500/20 border border-blue-500/30 rounded-xl p-4 flex items-center gap-3">
        <Shield className="w-5 h-5 text-blue-400 flex-shrink-0" />
        <div>
          <p className="text-sm font-semibold text-blue-300">Integrity Audit System</p>
          <p className="text-xs text-blue-200/70">Tamper-proof log verification with Merkle root snapshots</p>
        </div>
      </div>

      <div>
        <h2 className="text-3xl font-bold text-white mb-2">Log Snapshots</h2>
        <p className="text-gray-400">Merkle root snapshots created every 20 logs for integrity verification</p>
      </div>

      {isLoading ? (
        <div className="flex justify-center py-12">
          <div className="animate-spin rounded-full h-8 w-8 border border-cyan-500/30 border-t-cyan-500"></div>
        </div>
      ) : snapshots.length > 0 ? (
        <div className="grid grid-cols-1 gap-4 max-h-[calc(100vh-350px)] overflow-y-auto pr-2">
          {snapshots.map((snapshot, index) => {
            const verifyResult = verifyResults.get(index);
            const truncatedHash = snapshot.root_hash.substring(0, 16) + '...';
            const isValid = verifyResult?.valid ?? null;

            return (
              <div
                key={index}
                className="relative group"
              >
                <div className="absolute inset-0 bg-gradient-to-r from-blue-500/20 to-cyan-500/20 rounded-xl blur-xl opacity-0 group-hover:opacity-100 transition-opacity duration-500" />
                <div className="relative bg-gradient-to-br from-blue-500/20 to-cyan-500/20 backdrop-blur-xl border border-blue-500/30 rounded-xl p-5 hover:border-blue-500/50 transition-all duration-300">
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-3 mb-3">
                        <div className="w-3 h-3 rounded-full bg-blue-400 animate-pulse" />
                        <span className="text-sm font-bold text-blue-300">Snapshot #{index + 1}</span>
                        <span className="text-xs text-gray-500">
                          {new Date(snapshot.timestamp).toLocaleString()}
                        </span>
                      </div>

                      <div className="space-y-2 text-sm mb-4">
                        <div className="flex justify-between items-start gap-2">
                          <span className="text-gray-400">Log Range:</span>
                          <span className="text-cyan-300 font-mono">
                            {snapshot.batch_range[0]} - {snapshot.batch_range[1]} ({snapshot.log_count} logs)
                          </span>
                        </div>
                        <div className="flex justify-between items-start gap-2">
                          <span className="text-gray-400">Root Hash:</span>
                          <code className="text-green-300 text-xs font-mono break-all">
                            {truncatedHash}
                          </code>
                        </div>
                      </div>

                      {isValid !== null && (
                        <div
                          className={`flex items-center gap-2 text-sm font-semibold px-3 py-2 rounded-lg ${
                            isValid
                              ? 'bg-green-500/20 border border-green-500/30 text-green-300'
                              : 'bg-red-500/20 border border-red-500/30 text-red-300'
                          }`}
                        >
                          {isValid ? (
                            <>
                              <CheckCircle className="w-4 h-4" />
                              VALID - Chain integrity verified
                            </>
                          ) : (
                            <>
                              <XCircle className="w-4 h-4" />
                              TAMPERED - Chain integrity compromised
                            </>
                          )}
                        </div>
                      )}
                    </div>

                    <button
                      onClick={() => verifySnapshot(index, snapshot)}
                      disabled={isLoading}
                      className="px-4 py-2 bg-gradient-to-r from-blue-500/30 to-cyan-500/30 hover:from-blue-500/40 hover:to-cyan-500/40 border border-blue-500/40 rounded-lg text-blue-300 font-medium transition-all flex items-center gap-2 flex-shrink-0 whitespace-nowrap disabled:opacity-50"
                    >
                      <Zap className="w-4 h-4" />
                      Verify
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="flex flex-col items-center justify-center py-16 text-gray-400">
          <Shield className="w-16 h-16 mb-4 opacity-30" />
          <p className="text-lg font-medium">No Snapshots Yet</p>
          <p className="text-sm mt-1">Complete 20 logs to generate first Merkle root snapshot</p>
        </div>
      )}
    </div>
  );
}
