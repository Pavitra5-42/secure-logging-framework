import { useState } from 'react';
import Sidebar from './components/Sidebar';
import Dashboard from './components/Dashboard';
import Logs from './components/Logs';
import Analysis from './components/Analysis';
import Alerts from './components/Alerts';
import Auditor from './components/Auditor';

function App() {
  const [activeTab, setActiveTab] = useState('logs');

  const renderContent = () => {
    switch (activeTab) {
      case 'logs':
        return <Logs />;
      case 'analysis':
        return <Analysis />;
      case 'alerts':
        return <Alerts />;
      case 'auditor':
        return <Auditor />;
      default:
        return <Dashboard />;
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-gray-950 via-gray-900 to-gray-950 flex">
      <Sidebar activeTab={activeTab} setActiveTab={setActiveTab} />

      <main className="flex-1 overflow-auto">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top_right,_var(--tw-gradient-stops))] from-cyan-900/20 via-transparent to-transparent pointer-events-none" />
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_bottom_left,_var(--tw-gradient-stops))] from-blue-900/20 via-transparent to-transparent pointer-events-none" />

        <div className="relative p-8">
          {renderContent()}
        </div>
      </main>
    </div>
  );
}

export default App;
