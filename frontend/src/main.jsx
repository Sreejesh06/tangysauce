import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'
import { TabErrorBoundary } from './components/shared/ui'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <TabErrorBoundary label="Application">
      <App />
    </TabErrorBoundary>
  </StrictMode>,
)
