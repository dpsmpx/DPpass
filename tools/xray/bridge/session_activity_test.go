//go:build linux || windows

package bridge

import "testing"

func TestSessionActivityStop(t *testing.T) {
	var a sessionActivity
	if !a.begin() || !a.end() || !a.begin() || !a.begin() {
		t.Fatal("операция отклонена до отзыва")
	}
	drained := a.stop()
	if a.begin() || a.end() || drained != a.stop() {
		t.Fatal("потерян отзыв между двумя операциями")
	}
	select {
	case <-drained:
		t.Fatal("остановка подтверждена преждевременно")
	default:
	}
	if a.end() || a.begin() || drained != a.stop() {
		t.Fatal("разрешена работа после остановки")
	}
	select {
	case <-drained:
	default:
		t.Fatal("нет подтверждения завершения последней операции")
	}
	var empty sessionActivity
	select {
	case <-empty.stop():
	default:
		t.Fatal("пустой сеанс ожидает завершения")
	}
}
