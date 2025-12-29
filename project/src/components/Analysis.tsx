export default function Analysis() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-3xl font-bold text-white mb-2">Security Analysis</h2>
        <p className="text-gray-400">AI-powered threat detection and analysis</p>
      </div>

      <div className="relative group">
        <div className="absolute inset-0 bg-gradient-to-br from-cyan-500/10 to-blue-500/10 rounded-2xl blur-xl opacity-0 group-hover:opacity-100 transition-opacity duration-500" />
        <div className="relative bg-gray-900/50 backdrop-blur-xl border border-cyan-500/20 rounded-2xl p-6">
          <div className="text-center py-12 text-gray-400">
            <p>Analysis tools coming soon</p>
          </div>
        </div>
      </div>
    </div>
  );
}
