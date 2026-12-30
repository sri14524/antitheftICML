import React, { useEffect, useState } from 'react';
import { apiFetch } from '../utils/api';

const COLUMNS = ['id', 'username', 'submitted_url', 'status', 'created_at'];

// Stops spreadsheet programs from running a cell as a formula
const csvCell = (value) => {
  const text = String(value ?? '');
  const safe = /^[=+\-@]/.test(text) ? `\t${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
};

export default function ResultsTable() {
  const [rows, setRows] = useState([]);
  const [error, setError] = useState('');

  useEffect(() => {
    apiFetch('/api/scans?limit=1000')
      .then((data) => {
        const oldestFirst = [...(data.scans || [])].reverse();
        setRows(oldestFirst.map((s, i) => ({
          id: i + 1,
          username: s.username || '',
          submitted_url: s.input_value,
          status: s.verdict === 'Safe' ? 'Safe' : 'Unsafe',
          created_at: new Date(s.created_at).toLocaleString(),
        })));
      })
      .catch((err) => setError(err.message));
  }, []);

  const download = () => {
    const lines = [COLUMNS, ...rows.map((r) => COLUMNS.map((c) => r[c]))];
    const csv = '\uFEFF' + lines.map((l) => l.map(csvCell).join(',')).join('\r\n');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'scan-results.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="mb-6 rounded-2xl border border-slate-800 bg-slate-900 p-4">
      <button onClick={download} disabled={!rows.length}
        className="mb-3 px-3 py-1.5 rounded-xl border border-cyan-500/40 text-cyan-300 text-xs font-mono">
        Download for Excel
      </button>
      {error && <p className="text-rose-300 text-sm">{error}</p>}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm font-mono">
          <thead>
            <tr>{COLUMNS.map((c) => <th key={c} className="p-2">{c}</th>)}</tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id} className="border-t border-slate-800">
                {COLUMNS.map((c) => <td key={c} className="p-2">{r[c]}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
