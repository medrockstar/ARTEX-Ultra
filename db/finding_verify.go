package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// VerifyFindingTx records the closed-loop verification outcome on one finding
// inside an evidence transaction. taskID>0 restricts the write to findings that
// belong to that task (findings whose task was deleted keep NULL task_id and
// remain verifiable by any in-task caller).
// confirmed=true → verified_at; confirmed=false → disputed_at. Only backfills
// the timestamps and verification_note; does not change findings.status
// (disposition stays owned by the human/platform workflow).
func VerifyFindingTx(ctx context.Context, tx *sql.Tx, findingID, taskID int64, confirmed bool, note string) error {
	if note == "" {
		return errors.New("verification_note must not be empty")
	}
	var fTask sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&fTask); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if taskID > 0 && fTask.Valid && fTask.Int64 != taskID {
		return errors.New("finding does not belong to this task")
	}
	now := time.Now().UTC()
	query := `UPDATE findings SET disputed_at=$1, verification_note=$2 WHERE id=$3`
	if confirmed {
		query = `UPDATE findings SET verified_at=$1, verification_note=$2 WHERE id=$3`
	}
	res, err := tx.Exec(query, now, note, findingID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

// VerifyFinding updates one finding's verification state under the evidence
// lock, outside a caller-owned transaction.
func (d *DB) VerifyFinding(ctx context.Context, findingID, taskID int64, confirmed bool, note string) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		return VerifyFindingTx(ctx, tx, findingID, taskID, confirmed, note)
	})
}

// VerifyFinding records the closed-loop verification outcome on one finding
// through the exploration-scoped store.
func (s *ExplorationStore) VerifyFinding(ctx context.Context, findingID, taskID int64, confirmed bool, note string) error {
	return s.db.VerifyFinding(ctx, findingID, taskID, confirmed, note)
}
