//go:build verify

/*
Copyright 2027 The Kubermatic Kubernetes Platform contributors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package images

import (
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

const (
	kkpModule     = "k8c.io/kubermatic/v2/"
	collectorFunc = kkpModule + "cmd/kubermatic-installer.collectImages"
)

// collectedElsewhere lists functions that define a container but are not used by the
// collector, with the reason why mirror-images still finds their images.
var collectedElsewhere = map[string]string{
	"(*" + kkpModule + "pkg/controller/master-controller-manager/kubeone.reconciler).generateKubeOneActionJob": "kubeone.JobImages returns the same images",
	"(*" + kkpModule + "pkg/resources.TemplateDataBuilder).WithEtcdBackupDeleteContainer":                      "etcdBackupImages returns the image of this container",
	"(*" + kkpModule + "pkg/resources.TemplateDataBuilder).WithEtcdBackupStoreContainer":                       "etcdBackupImages returns the image of this container",
	kkpModule + "pkg/resources/etcd/backup.BackupJob":                                                          "the etcd StatefulSet uses the same etcd-launcher image",
}

var workloadFactory = regexp.MustCompile(`/reconciling\.Named(CronJob|DaemonSet|Deployment|Job|StatefulSet)ReconcilerFactory$`)

// TestMirrorImagesCollectsEveryWorkload fails when a function defines a container, but
// the collector behind mirror-images and list-images does not use that function.
//
// It only reads the source code. It cannot see images that are passed as arguments, or
// containers that the collector skips because of a condition.
func TestMirrorImagesCollectsEveryWorkload(t *testing.T) {
	pkgs, err := packages.Load(&packages.Config{
		Mode:       packages.NeedName | packages.NeedFiles | packages.NeedImports | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo,
		Dir:        "../../..",
		BuildFlags: []string{"-tags=ee"},
	}, "./pkg/...", "./cmd/...")
	if err != nil {
		t.Fatalf("Failed to load packages: %v", err)
	}

	uses := map[string][]string{}
	workloads := map[string]token.Position{}

	for _, pkg := range pkgs {
		if len(pkg.Errors) > 0 {
			t.Fatalf("Failed to load %s: %v", pkg.PkgPath, pkg.Errors)
		}

		if strings.HasPrefix(pkg.PkgPath, kkpModule+"pkg/test/") || strings.HasPrefix(pkg.PkgPath, kkpModule+"cmd/conformance-tester") {
			continue
		}

		for _, file := range pkg.Syntax {
			for name, node := range declarations(pkg.TypesInfo, file) {
				uses[name] = append(uses[name], usedObjects(pkg.TypesInfo, node)...)
				if definesWorkload(pkg.TypesInfo, node) {
					workloads[name] = pkg.Fset.Position(node.Pos())
				}
			}
		}
	}

	if _, ok := uses[collectorFunc]; !ok {
		t.Fatalf("%s does not exist anymore, update collectorFunc.", collectorFunc)
	}

	collected := map[string]bool{}
	var collect func(name string)
	collect = func(name string) {
		if collected[name] {
			return
		}
		collected[name] = true
		for _, used := range uses[name] {
			collect(used)
		}
	}
	collect(collectorFunc)

	for name, pos := range workloads {
		if !collected[name] && collectedElsewhere[name] == "" {
			t.Errorf("%s: mirror-images does not collect the images of %s. Add it to getImagesFromReconcilers, or getAdditionalImagesFromReconcilers for the Enterprise Edition.", pos, name)
		}
	}

	for name := range collectedElsewhere {
		if _, ok := workloads[name]; !ok || collected[name] {
			t.Errorf("Remove %s from collectedElsewhere, it is collected or does not define a container anymore.", name)
		}
	}
}

// declarations returns the functions and package-level variables in the file.
func declarations(info *types.Info, file *ast.File) map[string]ast.Node {
	result := map[string]ast.Node{}

	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			result[objectName(info.Defs[decl.Name])] = decl
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				if spec, ok := spec.(*ast.ValueSpec); ok {
					for _, ident := range spec.Names {
						result[objectName(info.Defs[ident])] = spec
					}
				}
			}
		}
	}

	return result
}

func objectName(obj types.Object) string {
	if fn, ok := obj.(*types.Func); ok {
		return fn.Origin().FullName()
	}

	return obj.Pkg().Path() + "." + obj.Name()
}

func usedObjects(info *types.Info, node ast.Node) []string {
	var names []string

	ast.Inspect(node, func(n ast.Node) bool {
		ident, ok := n.(*ast.Ident)
		if !ok {
			return true
		}

		switch obj := info.Uses[ident].(type) {
		case *types.Func:
			names = append(names, objectName(obj))
		case *types.Var:
			if obj.Pkg() != nil && obj.Parent() == obj.Pkg().Scope() {
				names = append(names, objectName(obj))
			}
		}

		return true
	})

	return names
}

func definesWorkload(info *types.Info, node ast.Node) bool {
	if fn, ok := node.(*ast.FuncDecl); ok {
		for result := range info.Defs[fn.Name].(*types.Func).Signature().Results().Variables() {
			if workloadFactory.MatchString(result.Type().String()) {
				return true
			}
		}
	}

	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.KeyValueExpr:
			found = found || isContainerImage(info, n.Key)
		case *ast.AssignStmt:
			for _, target := range n.Lhs {
				found = found || isContainerImage(info, target)
			}
		}

		return !found
	})

	return found
}

// isContainerImage is true for the Image field of corev1.Container, both as a key in a
// struct literal and as the target of an assignment.
func isContainerImage(info *types.Info, expr ast.Expr) bool {
	if selector, ok := expr.(*ast.SelectorExpr); ok {
		expr = selector.Sel
	}

	ident, ok := expr.(*ast.Ident)
	if !ok || ident.Name != "Image" {
		return false
	}

	field, ok := info.Uses[ident].(*types.Var)

	return ok && field.IsField() && field.Pkg().Path() == "k8s.io/api/core/v1"
}
