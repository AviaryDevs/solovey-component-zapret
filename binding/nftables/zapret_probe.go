//go:build linux && zapretproof

package nftables

import (
	"context"

	"github.com/AviaryDevs/solovey-platform/network/nftadapter"
	"github.com/AviaryDevs/solovey-runtime/network/planner"
)

type probePlan struct{ planner.ZapretPlan }

func (p probePlan) ProbeRevision() string { return p.Plan().Revision() }

func RenderZapretProbe(plan planner.ZapretPlan) (string, error) {
	return nftadapter.RenderZapretProbe(probePlan{plan})
}

// ZapretProbe binds the Planner to the Platform's existing namespace proof.
type ZapretProbe struct {
	*nftadapter.ZapretProbe
	plan planner.ZapretPlan
}

type ZapretProbeValidation struct {
	adapter  nftadapter.ZapretProbeValidation
	accepted planner.Accepted
}

type ZapretProbeSeal = nftadapter.ZapretProbeSeal

var ErrZapretProbeRecovery = nftadapter.ErrZapretProbeRecovery

func NewZapretProbe(plan planner.ZapretPlan, parentNamespace string) (*ZapretProbe, error) {
	adapter, err := nftadapter.NewZapretProbe(probePlan{plan}, parentNamespace)
	if err != nil {
		return nil, err
	}
	return &ZapretProbe{ZapretProbe: adapter, plan: plan}, nil
}

func (p *ZapretProbe) Validate(ctx context.Context, facts planner.Facts) (ZapretProbeValidation, error) {
	observation, err := p.ZapretProbe.Validate(ctx)
	if err != nil {
		return ZapretProbeValidation{}, err
	}
	accepted, err := planner.Accept(p.plan.Plan(), facts, p.CandidateDigest())
	return ZapretProbeValidation{adapter: observation, accepted: accepted}, err
}

func (p *ZapretProbe) Apply(ctx context.Context, validated ZapretProbeValidation, current planner.Facts) (ZapretProbeSeal, error) {
	return p.ZapretProbe.Apply(ctx, validated.adapter, func(digest string) error {
		return planner.CheckAccepted(validated.accepted, current, digest)
	})
}

func probeNamespace(parent string) (string, error) { return nftadapter.ProbeNamespace(parent) }
