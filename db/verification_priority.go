package db

// UnverifiedFinding is one not-yet-verified finding as the planner's
// verification-priority list shows it (S7).
type UnverifiedFinding struct {
	FindingID          int64  `json:"finding_id"`
	NodeID             int64  `json:"node_id"`
	Severity           string `json:"severity"`
	VulnClass          string `json:"vulnclass"`
	Name               string `json:"name"`
	Status             string `json:"status"`
	POE                int    `json:"poe_level"`
	VerificationStatus string `json:"verification_status"`
}

// UnverifiedFindings returns the exploration task's findings that are not
// verified, highest severity first (critical > high > medium > low > other),
// then oldest first. Dismissed dispositions (duplicate/false_positive/ignored)
// and verification_status=verified/false_positive are excluded. total is the
// full count before limit.
func (s *ExplorationStore) UnverifiedFindings(limit int) (items []UnverifiedFinding, total int, err error) {
	if s == nil || s.db == nil {
		return nil, 0, nil
	}
	if limit <= 0 {
		limit = 15
	}
	err = s.db.QueryRow(`SELECT COUNT(*)
FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id AND n.exploration_id = $1
WHERE COALESCE(f.verification_status,'unverified') NOT IN ('verified','false_positive')
  AND COALESCE(f.status,'') NOT IN ('duplicate','false_positive','ignored')`, s.expID).Scan(&total)
	if err != nil {
		return nil, 0, err
	}
	if total == 0 {
		return nil, 0, nil
	}
	rows, err := s.db.Query(`SELECT f.id, COALESCE(f.node_id,0), COALESCE(f.severity,''), COALESCE(f.vulnclass,''),
       COALESCE(f.name,''), COALESCE(f.status,''), COALESCE(f.poe_level,0), COALESCE(f.verification_status,'unverified')
FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id AND n.exploration_id = $1
WHERE COALESCE(f.verification_status,'unverified') NOT IN ('verified','false_positive')
  AND COALESCE(f.status,'') NOT IN ('duplicate','false_positive','ignored')
ORDER BY CASE lower(COALESCE(f.severity,''))
             WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
         f.id
LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	for rows.Next() {
		var it UnverifiedFinding
		if err := rows.Scan(&it.FindingID, &it.NodeID, &it.Severity, &it.VulnClass, &it.Name, &it.Status, &it.POE, &it.VerificationStatus); err != nil {
			return nil, total, err
		}
		items = append(items, it)
	}
	return items, total, rows.Err()
}
