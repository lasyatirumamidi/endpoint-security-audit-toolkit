import React from "react";

interface Props {
  severityFilter: string;
  onSeverityChange: (val: string) => void;
  categoryFilter: string;
  onCategoryChange: (val: string) => void;
  categories: string[];
  search: string;
  onSearchChange: (val: string) => void;
}

export function FilterBar({
  severityFilter,
  onSeverityChange,
  categoryFilter,
  onCategoryChange,
  categories,
  search,
  onSearchChange
}: Props) {
  return (
    <section className="filters">
      <select
        className="select"
        value={severityFilter}
        onChange={(e) => onSeverityChange(e.target.value)}
      >
        <option value="ALL">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
        <option value="PASS">PASS</option>
      </select>

      <select
        className="select"
        value={categoryFilter}
        onChange={(e) => onCategoryChange(e.target.value)}
      >
        {categories.map((cat) => (
          <option key={cat} value={cat}>
            {cat === "ALL" ? "All Categories" : cat}
          </option>
        ))}
      </select>

      <input
        className="input"
        type="search"
        placeholder="Search checks, CIS IDs, remediation..."
        value={search}
        onChange={(e) => onSearchChange(e.target.value)}
        style={{ flex: "1 1 240px" }}
      />
    </section>
  );
}
