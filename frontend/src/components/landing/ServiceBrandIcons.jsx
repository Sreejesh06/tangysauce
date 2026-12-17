import React from 'react';

export const MONITORED_SERVICES = [
  { id: 'azure-openai', name: 'Azure OpenAI', category: 'Azure Managed AI', accent: '#529CCA' },
  { id: 'ai-foundry', name: 'Azure AI Foundry', category: 'AI Studio', accent: '#9A6DD7' },
  { id: 'aws-bedrock', name: 'Amazon Bedrock', category: 'AWS Managed AI', accent: '#FFA344' },
  { id: 'aws-sagemaker', name: 'AWS SageMaker', category: 'AWS ML & Compute', accent: '#FFA344' },
  { id: 'gcp-vertex', name: 'GCP Vertex AI', category: 'GCP Managed AI', accent: '#4DAB9A' },
  { id: 'gcp-cloud-run', name: 'GCP Cloud Run', category: 'Serverless AI', accent: '#4DAB9A' },
  { id: 'container-apps', name: 'Container Apps', category: 'Agent Compute', accent: '#38BDF8' },
  { id: 'app-service', name: 'Azure App Service', category: 'Web & API Apps', accent: '#529CCA' },
  { id: 'aks', name: 'AKS / EKS / GKE', category: 'Kubernetes', accent: '#60A5FA' },
  { id: 'openai', name: 'OpenAI API', category: 'External LLM', accent: '#4DAB9A' },
  { id: 'anthropic', name: 'Anthropic Claude', category: 'External LLM', accent: '#FFA344' },
  { id: 'groq', name: 'Groq Cloud', category: 'Fast Inference', accent: '#FF7369' },
  { id: 'langgraph', name: 'LangGraph & CrewAI', category: 'Multi-Agent', accent: '#FFA344' },
  { id: 'autogen', name: 'AutoGen & SK', category: 'Agent Frameworks', accent: '#4DAB9A' },
  { id: 'otel', name: 'OpenTelemetry', category: 'GenAI Spans', accent: '#FFA344' },
  { id: 'vnet-tls', name: 'VNet / VPC Flows', category: 'Port-443 TLS & DNS', accent: '#9A6DD7' },
  { id: 'entra-id', name: 'Entra / IAM / SA', category: 'Cloud Identity', accent: '#4DAB9A' },
  { id: 'owasp-mitre', name: 'OWASP & MITRE', category: 'AI Benchmarks', accent: '#F2C94C' },
];

export function ServiceIcon({ id, size = 20, className = '' }) {
  const common = {
    width: size,
    height: size,
    viewBox: '0 0 24 24',
    fill: 'none',
    xmlns: 'http://www.w3.org/2000/svg',
    className,
    'aria-hidden': true,
  };

  switch (id) {
    case 'azure-openai':
      return (
        <svg {...common}>
          <path
            d="M12 3L19.8 7.5V16.5L12 21L4.2 16.5V7.5L12 3Z"
            fill="#529CCA"
            fillOpacity="0.16"
            stroke="#529CCA"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />
          <path
            d="M12 3V12M12 12L19.8 16.5M12 12L4.2 16.5"
            stroke="#9A6DD7"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
          <circle cx="12" cy="12" r="2.2" fill="#F0F0EF" />
        </svg>
      );

    case 'ai-foundry':
      return (
        <svg {...common}>
          <polygon
            points="12,2.8 20,7.4 20,16.6 12,21.2 4,16.6 4,7.4"
            fill="#9A6DD7"
            fillOpacity="0.16"
            stroke="#9A6DD7"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />
          <polygon
            points="12,6.8 16.5,9.4 16.5,14.6 12,17.2 7.5,14.6 7.5,9.4"
            fill="#529CCA"
            fillOpacity="0.24"
            stroke="#529CCA"
            strokeWidth="1.35"
          />
          <circle cx="12" cy="12" r="1.6" fill="#F0F0EF" />
        </svg>
      );

    case 'container-apps':
      return (
        <svg {...common}>
          <rect
            x="4"
            y="4.5"
            width="9.5"
            height="9.5"
            rx="2.2"
            fill="#38BDF8"
            fillOpacity="0.18"
            stroke="#38BDF8"
            strokeWidth="1.6"
          />
          <rect
            x="10.5"
            y="10"
            width="9.5"
            height="9.5"
            rx="2.2"
            fill="#529CCA"
            fillOpacity="0.22"
            stroke="#93C5FD"
            strokeWidth="1.6"
          />
          <path d="M7.5 8H10M14 14.5H16.5" stroke="#F0F0EF" strokeWidth="1.5" strokeLinecap="round" />
        </svg>
      );

    case 'app-service':
      return (
        <svg {...common}>
          <circle
            cx="12"
            cy="12"
            r="8.2"
            fill="#529CCA"
            fillOpacity="0.14"
            stroke="#529CCA"
            strokeWidth="1.6"
          />
          <ellipse cx="12" cy="12" rx="3.8" ry="8.2" stroke="#4DAB9A" strokeWidth="1.35" />
          <path d="M4.3 9.5H19.7M4.3 14.5H19.7" stroke="#529CCA" strokeWidth="1.3" strokeLinecap="round" />
        </svg>
      );

    case 'aks':
      return (
        <svg {...common}>
          <polygon
            points="12,3.2 18.8,6.5 20.5,13.9 15.8,19.8 8.2,19.8 3.5,13.9 5.2,6.5"
            fill="#60A5FA"
            fillOpacity="0.15"
            stroke="#60A5FA"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />
          <circle cx="12" cy="12" r="2.6" stroke="#F0F0EF" strokeWidth="1.5" />
          <path
            d="M12 3.2V9.4M18.8 6.5L14.2 10.4M20.5 13.9L14.6 12.6M15.8 19.8L13.1 14.4M8.2 19.8L10.9 14.4M3.5 13.9L9.4 12.6M5.2 6.5L9.8 10.4"
            stroke="#60A5FA"
            strokeWidth="1.25"
            strokeLinecap="round"
          />
        </svg>
      );

    case 'openai':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="8.2" fill="#4DAB9A" fillOpacity="0.12" stroke="#4DAB9A" strokeWidth="1.5" />
          <path
            d="M12 6.2L17 9.1V14.9L12 17.8L7 14.9V9.1L12 6.2Z"
            stroke="#E6E6E5"
            strokeWidth="1.45"
            strokeLinejoin="round"
          />
          <path
            d="M12 6.2V12M17 9.1L12 12M17 14.9L12 12M12 17.8V12M7 14.9L12 12M7 9.1L12 12"
            stroke="#4DAB9A"
            strokeWidth="1.2"
          />
        </svg>
      );

    case 'anthropic':
      return (
        <svg {...common}>
          <path
            d="M14.2 4.5L19.2 19.5H16.1L14.8 15.4H11.3L10 19.5H7L12 4.5H14.2Z"
            fill="#FFA344"
            fillOpacity="0.2"
            stroke="#FFA344"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />
          <path d="M5.2 19.5L8.7 9.2" stroke="#F0F0EF" strokeWidth="1.7" strokeLinecap="round" />
        </svg>
      );

    case 'groq':
      return (
        <svg {...common}>
          <rect
            x="3.5"
            y="3.5"
            width="17"
            height="17"
            rx="5"
            fill="#FF7369"
            fillOpacity="0.14"
            stroke="#FF7369"
            strokeWidth="1.55"
          />
          <path
            d="M13.2 6.5L8.2 12.6H12L10.8 17.5L15.8 11.4H12L13.2 6.5Z"
            fill="#FFA344"
            stroke="#FFA344"
            strokeWidth="1.2"
            strokeLinejoin="round"
          />
        </svg>
      );

    case 'langgraph':
      return (
        <svg {...common}>
          <path
            d="M6.8 16.5L12 6.8L17.2 16.5H6.8Z"
            stroke="#FFA344"
            strokeOpacity="0.65"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />
          <circle cx="12" cy="6.5" r="2.4" fill="#FFA344" />
          <circle cx="6.6" cy="16.8" r="2.4" fill="#9A6DD7" />
          <circle cx="17.4" cy="16.8" r="2.4" fill="#4DAB9A" />
        </svg>
      );

    case 'autogen':
      return (
        <svg {...common}>
          <circle
            cx="9.2"
            cy="12"
            r="4.7"
            fill="#4DAB9A"
            fillOpacity="0.18"
            stroke="#4DAB9A"
            strokeWidth="1.6"
          />
          <circle
            cx="14.8"
            cy="12"
            r="4.7"
            fill="#529CCA"
            fillOpacity="0.18"
            stroke="#529CCA"
            strokeWidth="1.6"
          />
          <circle cx="12" cy="12" r="1.7" fill="#F0F0EF" />
        </svg>
      );

    case 'otel':
      return (
        <svg {...common}>
          <circle cx="6.2" cy="16.8" r="2.2" fill="#FFA344" />
          <path
            d="M9.8 16.8C9.8 14.3 7.7 12.2 5.2 12.2"
            stroke="#FFA344"
            strokeWidth="1.65"
            strokeLinecap="round"
          />
          <path
            d="M14 16.8C14 11.9 10.1 8 5.2 8"
            stroke="#9A6DD7"
            strokeWidth="1.65"
            strokeLinecap="round"
          />
          <path
            d="M18.5 16.8C18.5 9.4 12.6 3.5 5.2 3.5"
            stroke="#529CCA"
            strokeWidth="1.65"
            strokeLinecap="round"
          />
        </svg>
      );

    case 'vnet-tls':
      return (
        <svg {...common}>
          <path
            d="M12 3.4L18.8 6.2V11.6C18.8 15.8 15.8 19.2 12 20.6C8.2 19.2 5.2 15.8 5.2 11.6V6.2L12 3.4Z"
            fill="#9A6DD7"
            fillOpacity="0.16"
            stroke="#9A6DD7"
            strokeWidth="1.55"
            strokeLinejoin="round"
          />
          <rect x="9.3" y="11" width="5.4" height="4.4" rx="1.2" fill="#529CCA" fillOpacity="0.3" stroke="#529CCA" strokeWidth="1.35" />
          <path d="M10.4 11V9.6C10.4 8.7 11.1 8 12 8C12.9 8 13.6 8.7 13.6 9.6V11" stroke="#F0F0EF" strokeWidth="1.35" strokeLinecap="round" />
        </svg>
      );

    case 'entra-id':
      return (
        <svg {...common}>
          <path
            d="M12 3.4L19.5 11.4L12 20.6L4.5 11.4L12 3.4Z"
            fill="#4DAB9A"
            fillOpacity="0.16"
            stroke="#4DAB9A"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />
          <circle cx="12" cy="10.4" r="2" stroke="#F0F0EF" strokeWidth="1.4" />
          <path d="M12 12.4V16.6M12 14.7H14.2" stroke="#529CCA" strokeWidth="1.5" strokeLinecap="round" />
        </svg>
      );

    case 'aws-bedrock':
      return (
        <svg {...common}>
          <path
            d="M4.2 15.6L12 19.8L19.8 15.6M4.2 12L12 16.2L19.8 12M12 4.2L19.8 8.4L12 12.6L4.2 8.4L12 4.2Z"
            fill="#FFA344"
            fillOpacity="0.16"
            stroke="#FFA344"
            strokeWidth="1.55"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle cx="12" cy="8.4" r="1.5" fill="#F0F0EF" />
        </svg>
      );

    case 'aws-sagemaker':
      return (
        <svg {...common}>
          <circle
            cx="12"
            cy="12"
            r="8.2"
            fill="#FFA344"
            fillOpacity="0.14"
            stroke="#FFA344"
            strokeWidth="1.5"
          />
          <path
            d="M8.5 9.2L12 7.2L15.5 9.2V14.8L12 16.8L8.5 14.8V9.2Z"
            stroke="#F0F0EF"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <circle cx="12" cy="12" r="1.8" fill="#FFA344" />
        </svg>
      );

    case 'gcp-vertex':
      return (
        <svg {...common}>
          <path
            d="M12 3.4L19.4 7.7V16.3L12 20.6L4.6 16.3V7.7L12 3.4Z"
            fill="#4DAB9A"
            fillOpacity="0.16"
            stroke="#4DAB9A"
            strokeWidth="1.55"
            strokeLinejoin="round"
          />
          <path
            d="M8.4 9.5L12 15.6L15.6 9.5"
            stroke="#F0F0EF"
            strokeWidth="1.65"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle cx="12" cy="8.5" r="1.35" fill="#529CCA" />
        </svg>
      );

    case 'gcp-cloud-run':
      return (
        <svg {...common}>
          <path
            d="M5 6.2L19.2 12L5 17.8L8.2 12L5 6.2Z"
            fill="#4DAB9A"
            fillOpacity="0.2"
            stroke="#4DAB9A"
            strokeWidth="1.55"
            strokeLinejoin="round"
          />
          <path d="M8.2 12H19.2" stroke="#529CCA" strokeWidth="1.4" strokeLinecap="round" />
        </svg>
      );

    case 'owasp-mitre':
      return (
        <svg {...common}>
          <path
            d="M12 3.2L19 6V11.8C19 16.2 16 19.4 12 20.8C8 19.4 5 16.2 5 11.8V6L12 3.2Z"
            fill="#F2C94C"
            fillOpacity="0.14"
            stroke="#F2C94C"
            strokeWidth="1.55"
            strokeLinejoin="round"
          />
          <path
            d="M9 12.1L11.1 14.2L15.3 9.7"
            stroke="#4DAB9A"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );

    default:
      return (
        <svg {...common}>
          <polygon
            points="12,3.5 19,7.5 19,16.5 12,20.5 5,16.5 5,7.5"
            fill="#9B9A97"
            fillOpacity="0.16"
            stroke="#E6E6E5"
            strokeWidth="1.5"
          />
          <circle cx="12" cy="12" r="2.3" fill="#FFA344" />
        </svg>
      );
  }
}

export function ServiceTile({ id, size = 36, iconSize = 19, className = '' }) {
  return (
    <span
      style={{ width: size, height: size }}
      className={`inline-flex shrink-0 items-center justify-center rounded-xl border border-white/[0.10] bg-[#252524] shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_4px_10px_rgba(0,0,0,0.35)] ${className}`}
    >
      <ServiceIcon id={id} size={iconSize} />
    </span>
  );
}
