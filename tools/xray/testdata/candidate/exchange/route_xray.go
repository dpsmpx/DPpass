//go:build linux

package bridge

import (
	"context"

	"github.com/xtls/xray-core/app/outbound"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// В 26.12.22 диспетчер принимает конкретный *router.Router и стирает
// принудительную метку перед вызовом обработчика. Отмечаем обычный
// локальный запрос до входа в ядро. Пробу или принудительную отправку
// через proxy нельзя перенаправить по временному правилу.
type localRouteKey struct{}

func (d *trackingDispatcher) routeContext(ctx context.Context) context.Context {
	if d.admission.scope != "local" {
		return ctx
	}
	eligible := d.admission.covered(ctx) && ctx.Value(serviceProbeContextKey{}) == nil &&
		session.GetForcedOutboundTagFromContext(ctx) == ""
	return context.WithValue(ctx, localRouteKey{}, eligible)
}

func (d *trackingDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*proxyLink, error) {
	if d.workerUDP != nil && d.workerUDP.ctx.Err() != nil {
		return nil, errWorkerInstance
	}
	return d.dispatch(d.routeContext(ctx), dest)
}

// Решение Xray уже принято, повторно правила не вычисляются. Меняем
// только выход proxy и сохраняем фактическую метку для учёта DPpass.
func (d *trackingDispatcher) selectHandler(ctx context.Context, base outbound.Handler) outbound.Handler {
	if base.Tag() != proxyTag || ctx.Value(localRouteKey{}) != true {
		return base
	}
	obs := session.OutboundsFromContext(ctx)
	content := session.ContentFromContext(ctx)
	if len(obs) == 0 || content == nil {
		return base
	}
	ob := obs[len(obs)-1]
	tag := d.serviceCandidate(session.InboundFromContext(ctx), ob, content.Protocol)
	if tag != "" {
		if selected := d.outbounds.GetHandler(tag); selected != nil {
			ob.Tag = tag
			return selected
		}
	}
	return base
}
