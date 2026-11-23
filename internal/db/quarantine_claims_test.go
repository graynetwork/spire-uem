package db_test

import (
	"context"
	"testing"
	"time"

	"github.com/spire-uem/spire-uem/internal/campaign"
	"github.com/spire-uem/spire-uem/internal/types"
)

// While a device is quarantined, every claim path that hands work to the device holds it:
// admin-typed commands, script runs, sensors and campaign work stay queued or pending.
// Incident-response commands (lock and other action directives, inventory refresh, reboot)
// still go through. After release the held work is claimed normally.
func TestQuarantine_HoldsQueuedWorkUntilRelease(t *testing.T) {
	pool := getTestPool(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	ctx := context.Background()
	repo := repoWithKEK(t, pool)
	suffix := time.Now().Format("150405.000000000")

	tag := "qhold-" + suffix
	dev := mkDevice(t, repo, ctx, []string{tag}, "")

	// Commands: one admin-typed shell command, and each incident-response command.
	shell, err := repo.EnqueueDeviceCommand(ctx, dev.ID, "id -u")
	if err != nil {
		t.Fatal(err)
	}
	lock, _ := repo.EnqueueDeviceCommand(ctx, dev.ID, types.ActionDirectivePrefix+`{"kind":"LOCK"}`)
	inv, _ := repo.EnqueueDeviceCommand(ctx, dev.ID, types.InventoryRefreshCommand)
	reboot, _ := repo.EnqueueDeviceCommand(ctx, dev.ID, types.RebootCommand)
	// '_' is a LIKE wildcard: a command that only matches the prefix under LIKE must be held.
	lookalike, _ := repo.EnqueueDeviceCommand(ctx, dev.ID, "__spire_actionX_:rm -rf /tmp/x")

	// Script run.
	s := mkScript(t, repo, ctx, "echo hi", nil)
	v, _ := repo.GetScriptVersion(ctx, *s.CurrentVersionID)
	runID, err := repo.QueueScriptRun(ctx, dev.ID, v, types.TriggerOnDemand, map[string]string{}, nil, "admin")
	if err != nil {
		t.Fatal(err)
	}

	// Sensor targeting the device.
	sensorName := "qhold_sensor_" + onlyAlnumLower(suffix)
	if _, err := repo.CreateSensor(ctx, &types.Sensor{Name: sensorName, ScriptVersionID: v.ID, ReturnType: types.SensorInteger,
		IntervalSeconds: types.SensorMinIntervalSeconds, TargetTags: []string{tag}, Enabled: true}, "admin"); err != nil {
		t.Fatal(err)
	}

	// Campaign work for the device.
	c := mkCampaign(t, repo, ctx, "cmp-qhold-"+suffix, nil, []string{tag})
	if err := repo.UpsertCampaignWork(ctx, c.ID, dev.ID, 0, []campaign.PackageWork{{Package: "curl", Target: campaign.TargetLatest}}); err != nil {
		t.Fatal(err)
	}

	if _, _, err := repo.CreateQuarantine(ctx, dev.ID, "test", "tester", types.QuarantineSourceManual); err != nil {
		t.Fatal(err)
	}

	cmds, err := repo.ClaimQueuedCommandsForDevice(ctx, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, c := range cmds {
		got[c.ID] = true
	}
	for name, id := range map[string]string{"lock": lock.ID, "inventory refresh": inv.ID, "reboot": reboot.ID} {
		if !got[id] {
			t.Errorf("%s command was held from a quarantined device; incident response must still go through", name)
		}
	}
	if got[shell.ID] {
		t.Error("admin-typed shell command was delivered to a quarantined device")
	}
	if got[lookalike.ID] {
		t.Error("a command resembling the action prefix (LIKE wildcard) was delivered to a quarantined device")
	}

	dirs, err := repo.ClaimScriptDirectivesForDevice(ctx, dev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) != 0 {
		t.Errorf("script run delivered to a quarantined device: %d directive(s)", len(dirs))
	}

	now := time.Now().UTC()
	sensors, err := repo.ClaimDueSensorDirectivesForDevice(ctx, dev.ID, dev.Tags, dev.PatchRing, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range sensors {
		if d.SensorName == sensorName {
			t.Error("sensor dispatched to a quarantined device")
		}
	}

	if _, ok, err := repo.ClaimCampaignDispatch(ctx, c.ID, dev.ID, 0); err != nil || ok {
		t.Errorf("campaign work claimed for a quarantined device: ok=%v err=%v", ok, err)
	}

	// Release: everything that was held is now delivered.
	if _, err := repo.ReleaseQuarantine(ctx, dev.ID, "tester", "ok"); err != nil {
		t.Fatal(err)
	}
	cmds, _ = repo.ClaimQueuedCommandsForDevice(ctx, dev.ID)
	got = map[string]bool{}
	for _, c := range cmds {
		got[c.ID] = true
	}
	if !got[shell.ID] || !got[lookalike.ID] {
		t.Error("held commands were not delivered after release")
	}
	dirs, _ = repo.ClaimScriptDirectivesForDevice(ctx, dev.ID)
	if len(dirs) != 1 || dirs[0].RunID != runID {
		t.Errorf("held script run not delivered after release: %+v", dirs)
	}
	sensors, _ = repo.ClaimDueSensorDirectivesForDevice(ctx, dev.ID, dev.Tags, dev.PatchRing, now)
	found := false
	for _, d := range sensors {
		found = found || d.SensorName == sensorName
	}
	if !found {
		t.Error("sensor not dispatched after release")
	}
	if _, ok, err := repo.ClaimCampaignDispatch(ctx, c.ID, dev.ID, 0); err != nil || !ok {
		t.Errorf("campaign work not claimable after release: ok=%v err=%v", ok, err)
	}

	q, err := repo.QuarantinedDeviceIDs(ctx, []string{dev.ID})
	if err != nil || q[dev.ID] {
		t.Errorf("QuarantinedDeviceIDs after release = %v, err %v", q, err)
	}
}
