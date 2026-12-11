package filter

type config struct {
	Version     string `yaml:"version"`
	ServiceName string `yaml:"service_name"`
	Filtering   struct {
		Include []string `yaml:"include_conditions"`
		Exclude []string `yaml:"exclude_conditions"`
	} `yaml:"filtering"`
	Extraction struct {
		Fields map[string]string `yaml:"fields"`
	} `yaml:"extraction"`
	Routing struct {
		Window *int `yaml:"batch_window_seconds"`
		Size   *int `yaml:"max_batch_size"`
	} `yaml:"routing"`
}
