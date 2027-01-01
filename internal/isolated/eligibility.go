package isolated

import (
	"context"
	"regexp"
)

// Platform selects a qualified pool. The template digest and qualification
// bind the placement to the same OS and CPU architecture.
type Platform struct{ OS, Arch string }

func (p Platform) valid() bool {
	return label.MatchString(p.OS) && label.MatchString(p.Arch)
}

// WorkflowClass has no queue, run, request or attempt identifier.
// Initially allow only one fixed, reviewed reusable workflow per pool.
type WorkflowClass struct {
	Platform                                Platform
	Repository, Workflow, SHA, InputsDigest string
	GroupID, ScaleSetID                     int64
}

var repository = regexp.MustCompile("^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$")
var workflow = regexp.MustCompile(`^[A-Za-z0-9_-]+\.ya?ml$`)

func (j WorkflowClass) valid() bool {
	return j.Platform.valid() && repository.MatchString(j.Repository) && workflow.MatchString(j.Workflow) &&
		revision.MatchString(j.SHA) && digest.MatchString(j.InputsDigest) && j.GroupID > 0 && j.ScaleSetID > 0
}

// Eligibility models the effective GitHub restrictions, not a sample
// queued job. Incomplete pagination or unknown group membership must fail.
// Review must establish that every possible invocation is safe.
type Eligibility struct {
	Complete, SelectedRepos, RestrictedWorkflows, Reviewed, Ephemeral bool
	GroupID, ScaleSetID                                               int64
	Platform                                                          Platform
	Repositories, Workflows                                           []string
	InputsDigest                                                      string
}

func (c *Controller) eligible(ctx context.Context, j WorkflowClass) bool {
	if c.jobs == nil || !j.valid() {
		return false
	}
	e, err := c.jobs.eligibility(ctx, j.Platform)
	return err == nil && e.Complete && e.SelectedRepos && e.RestrictedWorkflows && e.Reviewed && e.Ephemeral &&
		e.Platform == j.Platform && e.GroupID == j.GroupID && e.ScaleSetID == j.ScaleSetID &&
		len(e.Repositories) == 1 && e.Repositories[0] == j.Repository && len(e.Workflows) == 1 &&
		e.Workflows[0] == j.Repository+"/.github/workflows/"+j.Workflow+"@"+j.SHA && e.InputsDigest == j.InputsDigest
}

// Assignment is observed only after delivery. Audit cannot grant eligibility.
type Assignment struct {
	Class                    WorkflowClass
	Registration, Run, JobID int64
	Attempt                  int
	Runner                   string
}

func (a Assignment) matches(j WorkflowClass, registration int64, runner string) bool {
	return a.Class == j && a.Registration == registration && a.Run > 0 && a.JobID > 0 && a.Attempt > 0 && a.Runner == runner
}
