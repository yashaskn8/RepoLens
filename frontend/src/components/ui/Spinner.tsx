import React from 'react';

export interface SpinnerProps {
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

export const Spinner: React.FC<SpinnerProps> = ({ size = 'md', className = '' }) => {
  const pixels = { sm: 14, md: 20, lg: 32 }[size];

  return (
    <span
      role="status"
      aria-label="Loading"
      className={`repolens-spinner ${className}`}
      style={{ width: pixels, height: pixels, borderWidth: size === 'lg' ? 3 : 2 }}
    />
  );
};
