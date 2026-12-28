import React from 'react';

interface DomainChoiceProps {
  label: string;
  domains: string[];
  onChoose: (domain: string) => void;
}

/** Explicit routing-domain pick after an ambiguous-endpoint 409. Nothing is preselected. */
export const DomainChoice: React.FC<DomainChoiceProps> = ({ label, domains, onChoose }) => (
  <div
    role="group"
    aria-label={label}
    style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', flexWrap: 'wrap', gap: '0.5rem', marginTop: '0.75rem', fontSize: '0.8rem' }}
  >
    <span>{label}:</span>
    {domains.map((domain) => (
      <button
        key={domain}
        type="button"
        className="btn-secondary"
        onClick={() => onChoose(domain)}
        style={{ fontSize: '0.8rem', padding: '0.25rem 0.6rem' }}
      >
        {domain}
      </button>
    ))}
  </div>
);
