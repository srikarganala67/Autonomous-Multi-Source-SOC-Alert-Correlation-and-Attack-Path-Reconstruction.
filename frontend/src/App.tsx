import React, { useState } from 'react';
import { DEMO_SNAPSHOT } from './api/client';
import { SocDashboard } from './components/dashboard/SocDashboard';
import { LandingPage } from './components/landing/LandingPage';
import type { DataMode } from './types/aegis';

export function App() {
  const [view, setView] = useState<'landing' | 'dashboard'>('landing');
  const [dashboardMode, setDashboardMode] = useState<DataMode>('live');

  const openDashboard = (mode: DataMode) => {
    setDashboardMode(mode);
    setView('dashboard');
    window.scrollTo({ top: 0, behavior: 'auto' });
  };

  if (view === 'dashboard') {
    return (
      <SocDashboard
        initialMode={dashboardMode}
        snapshot={DEMO_SNAPSHOT}
        onReturnHome={() => {
          setView('landing');
          window.scrollTo({ top: 0, behavior: 'auto' });
        }}
      />
    );
  }

  return (
    <LandingPage
      snapshot={DEMO_SNAPSHOT}
      onGetStarted={() => openDashboard('live')}
      onExploreDemo={() => openDashboard('demo')}
    />
  );
}

export default App;
