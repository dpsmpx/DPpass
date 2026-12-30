//go:build linux || windows

package bridge

import "sync"

// Счётчик операций одного сеанса. Запрет новых вызовов и регистрация
// уже начатых сериализованы. Сигнал завершения не теряется при тайм-ауте.
type sessionActivity struct {
	mu      sync.Mutex
	active  int
	drained chan struct{}
}

func (a *sessionActivity) begin() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.drained != nil {
		return false
	}
	a.active++
	return true
}

// Возвращает false, если результат получен уже после отзыва сеанса.
func (a *sessionActivity) end() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.active--
	if a.drained == nil {
		return true
	}
	if a.active == 0 {
		close(a.drained)
	}
	return false
}

func (a *sessionActivity) stop() <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.drained == nil {
		a.drained = make(chan struct{})
		if a.active == 0 {
			close(a.drained)
		}
	}
	return a.drained
}
