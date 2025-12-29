import { Lock, CheckCircle } from 'lucide-react';

interface ChainStatusProps {
  chainLength: number;
  latestHash: string;
  lastUpdate: Date | null;
}

export default function ChainStatus({ chainLength, latestHash, lastUpdate }: ChainStatusProps) {
  const truncatedHash = latestHash.substring(0, 16) + '...';

  return (
    <div className="relative group">
      <div className="absolute inset-0 bg-gradient-to-r from-emerald-500/20 to-cyan-500/20 rounded-xl blur-xl opacity-0 group-hover:opacity-100 transition-opacity duration-500" />
      <div className="relative bg-gradient-to-br from-emerald-500/20 to-cyan-500/20 backdrop-blur-xl border border-emerald-500/30 rounded-xl p-4 hover:border-emerald-500/40 transition-all duration-300">
        <div className="flex items-start justify-between">
          <div className="flex-1">
            <div className="flex items-center gap-2 mb-3">
              <div className="relative">
                <Lock className="w-5 h-5 text-emerald-400" />
                <style>{`
                  @keyframes lock-pulse {
                    0%, 100% { filter: drop-shadow(0 0 4px rgba(16, 185, 129, 0.4)); }
                    50% { filter: drop-shadow(0 0 12px rgba(16, 185, 129, 0.7)); }
                  }
                  .lock-animated {
                    animation: lock-pulse 2s ease-in-out infinite;
                  }
                `}</style>
                <Lock className="lock-animated absolute w-5 h-5 text-emerald-400" />
              </div>
              <span className="text-sm font-bold text-emerald-300">Tamper-Proof Active</span>
            </div>

            <div className="space-y-2 text-sm">
              <div className="flex justify-between">
                <span className="text-gray-400">Chain Length:</span>
                <span className="text-emerald-300 font-mono font-semibold">{chainLength} logs</span>
              </div>
              <div className="flex justify-between">
                <span className="text-gray-400">Latest Hash:</span>
                <span className="text-cyan-300 font-mono text-xs">{truncatedHash}</span>
              </div>
              {lastUpdate && (
                <div className="flex justify-between text-xs">
                  <span className="text-gray-500">Last Verified:</span>
                  <span className="text-gray-400">{lastUpdate.toLocaleTimeString()}</span>
                </div>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2 ml-4 flex-shrink-0">
            <div className="w-3 h-3 rounded-full bg-emerald-400 animate-pulse shadow-lg shadow-emerald-400/50" />
            <span className="text-xs text-emerald-300 font-medium whitespace-nowrap">SECURE</span>
          </div>
        </div>
      </div>
    </div>
  );
}
