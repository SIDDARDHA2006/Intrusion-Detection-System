import React from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { OverviewPage } from "./pages/OverviewPage";
import { LiveMonitoringPage } from "./pages/LiveMonitoringPage";
import { TrafficAnalysisPage } from "./pages/TrafficAnalysisPage";
import { ThreatDetectionPage } from "./pages/ThreatDetectionPage";
import { AttackAnalyticsPage } from "./pages/AttackAnalyticsPage";
import { ModelPerformancePage } from "./pages/ModelPerformancePage";
import { DetectionHistoryPage } from "./pages/DetectionHistoryPage";
import { SettingsPage } from "./pages/SettingsPage";
import { LoginPage } from "./pages/LoginPage";

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/" element={<Layout />}>
          <Route index element={<OverviewPage />} />
          <Route path="monitoring" element={<LiveMonitoringPage />} />
          <Route path="analysis" element={<TrafficAnalysisPage />} />
          <Route path="threats" element={<ThreatDetectionPage />} />
          <Route path="analytics" element={<AttackAnalyticsPage />} />
          <Route path="model" element={<ModelPerformancePage />} />
          <Route path="history" element={<DetectionHistoryPage />} />
          <Route path="settings" element={<SettingsPage />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
