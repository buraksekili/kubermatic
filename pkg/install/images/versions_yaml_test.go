//go:build ee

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
	"os"
	"path/filepath"
	"testing"

	"github.com/distribution/reference"
	"github.com/sirupsen/logrus"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"

	kubermaticv1 "k8c.io/kubermatic/sdk/v2/apis/kubermatic/v1"
	"k8c.io/kubermatic/v2/codegen/version-reporter/pkg/config"
	"k8c.io/kubermatic/v2/pkg/defaulting"
	"k8c.io/kubermatic/v2/pkg/features"
	"k8c.io/kubermatic/v2/pkg/resources"
	"k8c.io/kubermatic/v2/pkg/resources/certificates"
	"k8c.io/kubermatic/v2/pkg/version/kubermatic"

	"k8s.io/apimachinery/pkg/util/sets"
)

const repoRoot = "../../.."

func TestVersionsYAMLListsEveryImage(t *testing.T) {
	kkpConfig, err := defaulting.DefaultConfiguration(&kubermaticv1.KubermaticConfiguration{
		Spec: kubermaticv1.KubermaticConfigurationSpec{
			FeatureGates: map[string]bool{features.ExternalApplicationCatalogManager: true},
		},
	}, zap.NewNop().Sugar())
	if err != nil {
		t.Fatalf("Failed to default KubermaticConfiguration: %v", err)
	}

	// mirror-images adds the web terminal image separately
	deployed := sets.New(repository(t, resources.WEBTerminalImage))
	for _, clusterVersion := range getLatestMinorVersions(kkpConfig) {
		for _, cloudSpec := range GetCloudSpecs() {
			images, err := GetImagesForVersion(logrus.New(), clusterVersion, cloudSpec, GetCNIPlugins()[0], true, kkpConfig, nil, kubermatic.GetFakeVersions(), certificates.NewFakeCABundle(), "")
			if err != nil {
				t.Fatalf("Failed to get images for %s on %s: %v", clusterVersion.Version, cloudSpec.ProviderName, err)
			}

			for _, image := range images {
				deployed.Insert(repository(t, image))
			}
		}
	}

	listed := sets.New[string]()
	for _, product := range loadVersionsYAML(t).Products {
		listed.Insert(product.Images...)
	}

	for _, image := range sets.List(deployed.Difference(listed)) {
		t.Errorf("KKP deploys %s, but hack/versions.yaml does not list it. Add it to the images of its product.", image)
	}

	for _, image := range sets.List(listed.Difference(deployed)) {
		t.Errorf("hack/versions.yaml lists %s, but mirror-images does not collect it. Remove it if KKP does not use it anymore, otherwise fix pkg/install/images.", image)
	}
}

func TestVersionsYAMLListsEveryChartWithDependencies(t *testing.T) {
	listed := sets.New[string]()
	for _, product := range loadVersionsYAML(t).Products {
		for _, occurrence := range product.Occurrences {
			if occurrence.HelmChart != nil {
				listed.Insert(occurrence.HelmChart.Directory)
			}
		}
	}

	found := 0
	for _, pattern := range []string{"charts/*/Chart.yaml", "charts/*/*/Chart.yaml"} {
		files, err := filepath.Glob(filepath.Join(repoRoot, pattern))
		if err != nil {
			t.Fatalf("Failed to find Helm charts: %v", err)
		}

		for _, file := range files {
			content, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("Failed to read chart: %v", err)
			}

			var chart struct {
				Dependencies []any `yaml:"dependencies"`
			}
			if err := yaml.Unmarshal(content, &chart); err != nil {
				t.Fatalf("Failed to parse %s: %v", file, err)
			}

			if len(chart.Dependencies) == 0 {
				continue
			}
			found++

			directory, err := filepath.Rel(repoRoot, filepath.Dir(file))
			if err != nil {
				t.Fatalf("Failed to get the path of %s: %v", file, err)
			}

			if !listed.Has(directory) {
				t.Errorf("%s has dependencies, but hack/versions.yaml does not list it. Add a helmChart occurrence to its product.", directory)
			}
		}
	}

	if found == 0 {
		t.Fatal("Found no Helm charts with dependencies.")
	}
}

func loadVersionsYAML(t *testing.T) *config.Config {
	t.Helper()

	cfg, err := config.Load(filepath.Join(repoRoot, "hack/versions.yaml"))
	if err != nil {
		t.Fatalf("Failed to load hack/versions.yaml: %v", err)
	}

	return cfg
}

// repository returns the image name without tag and digest.
func repository(t *testing.T, image string) string {
	t.Helper()

	named, err := reference.ParseNormalizedNamed(image)
	if err != nil {
		t.Fatalf("Failed to parse image %q: %v", image, err)
	}

	return named.Name()
}
