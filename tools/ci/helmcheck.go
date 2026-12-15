package main

import (
	"bytes"
	"fmt"
	"strings"
)

// refused are the values for which the chart must not render: no TLS Secret and none made, and an Ingress without its host.
var refused = [][]string{
	{"--set", "tls.generate.enabled=false"},
	{"--set", "ingress.enabled=true"},
}

// variants are the values the chart is rendered with and checked against the schema of Kubernetes.
var variants = [][]string{
	{},
	{"--set", "tls.existingSecret=hsmgate-tls"},
	{"--set", "audit.persistence.enabled=true", "--set", "networkPolicy.enabled=true", "--set", "ingress.enabled=true", "--set", "ingress.host=hsmgate.example.com"},
	{"--set", "softToken.generate=false", "--set", "softToken.existingSecret=mine", "--set", "image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000"},
}

// helmcheck: ci helmcheck [-chart deploy/helm/hsmgate] [-kubeconform /tmp/kubeconform] [-kubernetes 1.30.0]
func helmcheck(t *tool, args []string) error {
	fs := t.flags("helmcheck")
	chart := fs.String("chart", "deploy/helm/hsmgate", "the chart")
	kc := fs.String("kubeconform", "/tmp/kubeconform", "the kubeconform program")
	version := fs.String("kubernetes", "1.30.0", "the version of Kubernetes to check against")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := t.show("", nil, "helm", "lint", "--strict", *chart); err != nil {
		return fmt.Errorf("helm lint: %w", err)
	}
	for _, set := range refused {
		if err := t.quiet("", nil, "helm", append([]string{"template", "t", *chart}, set...)...); err == nil {
			return fmt.Errorf("helm template with %s was accepted; it must be refused", strings.Join(set, " "))
		}
	}
	for _, set := range variants {
		var rendered bytes.Buffer
		err := t.run(call{name: "helm", args: append([]string{"template", "t", *chart}, set...), stdout: &rendered, stderr: t.stderr})
		if err != nil {
			return fmt.Errorf("helm template %s: %w", strings.Join(set, " "), err)
		}
		err = t.run(call{name: *kc, args: []string{"-strict", "-summary", "-kubernetes-version", *version, "-"}, stdin: &rendered, stdout: t.stdout, stderr: t.stderr})
		if err != nil {
			return fmt.Errorf("kubeconform with %q: %w", strings.Join(set, " "), err)
		}
	}
	return nil
}
