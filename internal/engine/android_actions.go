package engine

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type AndroidAction struct {
	Touch  *AndroidTouchInput  `json:"touch,omitempty"`
	Key    *ComputerKeyInput   `json:"key,omitempty"`
	Type   *ComputerTypeInput  `json:"type,omitempty"`
	Launch *AndroidLaunchInput `json:"launch,omitempty"`
}

type AndroidActionsInput struct {
	Actions []AndroidAction `json:"actions"`
}

type AndroidActionsOutput struct {
	Completed int    `json:"completed"`
	Error     string `json:"error,omitempty"`
}

func (e *Engine) androidActions(ctx context.Context, in AndroidActionsInput) (AndroidActionsOutput, error) {
	if e.android == nil || !e.cfg.AllowComputerControl {
		return AndroidActionsOutput{}, errors.New("computer_actions requires Android computer control")
	}
	if len(in.Actions) == 0 || len(in.Actions) > 8 {
		return AndroidActionsOutput{}, errors.New("computer_actions requires 1 to 8 steps")
	}
	for i, action := range in.Actions {
		count := 0
		for _, present := range []bool{action.Touch != nil, action.Key != nil, action.Type != nil, action.Launch != nil} {
			if present {
				count++
			}
		}
		if count != 1 {
			return AndroidActionsOutput{}, fmt.Errorf("action %d must contain exactly one operation", i+1)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	out := AndroidActionsOutput{}
	for _, action := range in.Actions {
		err := e.checkContext(ctx)
		if err == nil {
			switch {
			case action.Touch != nil:
				err = e.androidTouch(ctx, *action.Touch)
			case action.Key != nil:
				err = e.androidKey(ctx, *action.Key)
			case action.Type != nil:
				err = e.androidType(ctx, *action.Type)
			case action.Launch != nil:
				err = e.androidLaunch(ctx, *action.Launch)
			}
		}
		if err != nil {
			out.Error = err.Error()
			break
		}
		out.Completed++
	}
	return out, nil
}
