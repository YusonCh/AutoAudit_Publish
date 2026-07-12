import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "@/components/Layout/AppShell";
import { Card } from "@/components/ui/Card";

const Login = lazy(() => import("@/pages/Login"));
const Dashboard = lazy(() => import("@/pages/Dashboard"));
const AuditWorkbench = lazy(() => import("@/pages/AuditWorkbench"));
const ReportView = lazy(() => import("@/pages/ReportView"));
const Generation = lazy(() => import("@/pages/Generation"));
const Fix = lazy(() => import("@/pages/Fix"));
const ChatAssistant = lazy(() => import("@/pages/ChatAssistant"));
const ToolsCenter = lazy(() => import("@/pages/ToolsCenter"));
const OpsCenter = lazy(() => import("@/pages/OpsCenter"));
const Settings = lazy(() => import("@/pages/Settings"));

export default function App() {
  return (
    <Suspense fallback={<Card className="m-8">Loading...</Card>}>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route element={<AppShell />}>
          <Route path="/" element={<Dashboard />} />
          <Route path="/workbench" element={<AuditWorkbench />} />
          <Route path="/report" element={<ReportView />} />
          <Route path="/generation" element={<Generation />} />
          <Route path="/fix" element={<Fix />} />
          <Route path="/chat" element={<ChatAssistant />} />
          <Route path="/tools" element={<ToolsCenter />} />
          <Route path="/ops" element={<OpsCenter />} />
          <Route path="/settings" element={<Settings />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}
