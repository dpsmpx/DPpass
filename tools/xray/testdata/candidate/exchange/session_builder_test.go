//go:build linux

package bridge

import (
	"context"
	"errors"
	"github.com/xtls/xray-core/core"
)

// В 26.12.22 core.New создаёт DNS и правила до возврата экземпляра.
// Разделяем сборку, чтобы они с самого начала видели обёртки DPpass.
// Стенд принимает конфигурации без слушателей. Вид входа задаётся
// владельцем сеанса и не выбирается из импортированного JSON.
func newCandidateInstance(cfg *core.Config) (*core.Instance, error) {
	return newCandidateSession(context.Background(), cfg, false)
}

func newCandidateSession(ctx context.Context, cfg *core.Config, local bool) (*core.Instance, error) {
	if activeTransport.Load() != nil {
		return nil, errors.New("стенд: транспорт предыдущей сессии ещё занят")
	}
	if len(cfg.Inbound) != 0 || len(cfg.Extension) != 0 {
		return nil, errors.New("стенд: входы и расширения не поддержаны")
	}
	return assembleSession(ctx, cfg, local, true)
}
