import { initializeTelemetry } from './telemetryRuntime';
import { TelemetryFirstRunNotice } from './TelemetryFirstRunNotice';
import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './index.css';

ReactDOM.createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <App />
    <TelemetryFirstRunNotice />
  </React.StrictMode>,
);

void initializeTelemetry();
