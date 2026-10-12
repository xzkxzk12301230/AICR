package scan

// Built once from the already parsed function list. Keep original order and
// first-match behavior (including overlapping function scopes).
type logicPreparationIndex struct {
	functions  []logicFunction
	byFile     map[string][]logicFunction
	byResource map[string][]int
	controls   []int
}

func newLogicPreparationIndex(functions []logicFunction) *logicPreparationIndex {
	x := &logicPreparationIndex{functions: functions, byFile: map[string][]logicFunction{}, byResource: map[string][]int{}}
	for i, fn := range functions {
		x.byFile[fn.filePath] = append(x.byFile[fn.filePath], fn)
		if key := logicResourceKey(fn.name); key != "" {
			x.byResource[key] = append(x.byResource[key], i)
		}
		if logicGlobalControlFunction(fn) {
			x.controls = append(x.controls, i)
		}
	}
	return x
}

func (x *logicPreparationIndex) contextFunctions(target logicFunction) []logicFunction {
	// Merge two already ordered lists, stopping at the existing six-reference
	// context window. Do not scan/re-evaluate every repository function per hit.
	related, controls := x.byResource[logicResourceKey(target.name)], x.controls
	result := make([]logicFunction, 0, 6)
	for len(result) < 6 && (len(related) > 0 || len(controls) > 0) {
		var n int
		if len(controls) == 0 || len(related) > 0 && related[0] < controls[0] {
			n = related[0]
			related = related[1:]
		} else {
			n = controls[0]
			controls = controls[1:]
			if len(related) > 0 && related[0] == n {
				related = related[1:]
			}
		}
		fn := x.functions[n]
		if fn.filePath == target.filePath && fn.startLine == target.startLine {
			continue
		}
		result = append(result, fn)
	}
	return result
}
