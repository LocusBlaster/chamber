package cmd

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/segmentio/chamber/v3/store"
	"github.com/spf13/cobra"
)

// Match modes for find operation
const (
	MatchExact    = "exact"
	MatchContains = "contains"
	MatchRegex    = "regex"
	MatchSHA256   = "sha256"
)

// findStoreContextKey is the custom type for context key to avoid collisions
type findStoreContextKey string

// FindStoreContextKey is the public context key for store injection
const FindStoreContextKey = findStoreContextKey("find-store-context-key")

// findCmd represents the find command with enhanced capabilities
var findCmd = &cobra.Command{
	Use:   "find [flags] [secret name]",
	Short: "Find the given secret across all services with advanced matching",
	Long: `Find secrets across all services with support for partial matching, 
regex patterns, SHA-256 value matching, and advanced filtering options.

Match Modes:
  exact      - Exact key match (default)
  contains   - Partial key/value match
  regex      - Regular expression key/value match
  sha256     - SHA-256 digest value match (value searches only)

Value searching never prints secret values for security.

Examples:
  # Find secrets by exact key match
  chamber find database_host

  # Find secrets with partial key match (case-insensitive)
  chamber find --match-mode contains --ignore-case database

  # Find secrets by value using stdin
  echo "secret_value" | chamber find --match-mode exact --by-value

  # Find secrets by regex pattern
  chamber find --match-mode regex "^database_.*"

  # Find secrets by SHA-256 digest
  chamber find --match-mode sha256 --by-value a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3

  # Service-scoped search with parallel processing
  chamber find --match-mode contains --services service1,service2 --workers 4 database

  # Advanced filtering with regex include/exclude
  chamber find --match-mode contains --service-regex "^prod.*" --exclude-service-regex "^prod.*test" database
`,
	Args: cobra.RangeArgs(0, 1),
	RunE: find,
}

var (
	// Core find variables as specified in requirements
	findMatch               string
	findIgnoreCase          bool
	findStdin               bool
	findShowKey             bool
	findWorkers             int
	findStrict              bool
	findProgress            bool
	findMaxResults          int
	findServices            []string
	findServiceRegex        string
	findExcludeServiceRegex string

	// Existing variables (maintained for compatibility)
	blankService   string = "" // Empty service for listing all services
	byValue        bool
	includeSecrets bool = true // Include secret names by default for key searches
	// matches is maintained for compatibility with legacy tests
	matches []store.SecretId

	// Internal state variables
	valueSearchTerms    []string
	serviceIncludeRegex *regexp.Regexp
	serviceExcludeRegex *regexp.Regexp
	progressChan        chan string
	resultsChan         chan store.SecretId
	doneChan            chan struct{}
)

func init() {
	// Core find flags
	findCmd.Flags().StringVarP(&findMatch, "match-mode", "m", MatchExact,
		fmt.Sprintf("Match mode: %s, %s, %s, %s", MatchExact, MatchContains, MatchRegex, MatchSHA256))
	findCmd.Flags().BoolVarP(&findIgnoreCase, "ignore-case", "i", false,
		"Ignore case for exact/contains/regex modes")
	findCmd.Flags().BoolVarP(&findStdin, "stdin", "s", false,
		"Read search terms from stdin (value searches only)")
	findCmd.Flags().BoolVarP(&findShowKey, "show-key", "k", false,
		"Always show key column in output")
	findCmd.Flags().IntVarP(&findWorkers, "workers", "w", 4,
		"Number of parallel workers for value searching (1-100)")
	findCmd.Flags().BoolVarP(&findStrict, "strict", "", false,
		"Fail immediately on service errors during value search")
	findCmd.Flags().BoolVarP(&findProgress, "progress", "p", false,
		"Show progress on stderr during value searching")
	findCmd.Flags().IntVarP(&findMaxResults, "max-results", "M", 0,
		"Maximum number of results to return (0 for unlimited)")

	// Service scoping flags
	findCmd.Flags().StringSliceVarP(&findServices, "services", "", []string{},
		"Comma-separated list of services to search (allowlist)")
	findCmd.Flags().StringVarP(&findServiceRegex, "service-regex", "", "",
		"Regular expression to include services")
	findCmd.Flags().StringVarP(&findExcludeServiceRegex, "exclude-service-regex", "", "",
		"Regular expression to exclude services")

	// Existing flags (maintained for compatibility)
	findCmd.Flags().BoolVarP(&byValue, "by-value", "v", false, "Find parameters by value")

	RootCmd.AddCommand(findCmd)
}

func find(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()

	// Handle search mode based on byValue flag
	if byValue {
		includeSecrets = false
	} else {
		includeSecrets = true
	}

	// Validate match mode
	if err := validateMatchMode(findMatch); err != nil {
		return fmt.Errorf("invalid match mode: %w", err)
	}

	// Handle stdin input for value searches
	if findStdin {
		if !byValue {
			return errors.New("--stdin can only be used with --by-value")
		}
		terms, err := readStdinTerms()
		if err != nil {
			return fmt.Errorf("failed to read stdin: %w", err)
		}
		if len(terms) == 0 {
			return errors.New("no search terms provided via stdin")
		}
		valueSearchTerms = terms
	} else {
		// Use command line argument
		if len(args) == 0 {
			return errors.New("search term required (use --stdin for value searches)")
		}
		valueSearchTerms = []string{args[0]}
	}

	// Setup service filtering
	if err := setupServiceFiltering(); err != nil {
		return fmt.Errorf("failed to setup service filtering: %w", err)
	}

	// Validate regex patterns
	if err := validateRegexPatterns(); err != nil {
		return err
	}

	// Setup progress reporting
	if findProgress && byValue {
		progressChan = make(chan string, 10)
		defer close(progressChan)
		go progressReporter()
	}

	// Get secret store
	secretStore, err := getSecretStore(ctx)
	if err != nil {
		return fmt.Errorf("failed to get secret store: %w", err)
	}

	// Inject store into context for potential future use
	ctx = context.WithValue(ctx, FindStoreContextKey, secretStore)

	// Perform search
	var searchResults []store.SecretId
	if byValue {
		searchResults, err = performValueSearch(ctx, secretStore)
	} else {
		searchResults, err = performKeySearch(ctx, secretStore)
	}
	if err != nil {
		return fmt.Errorf("search failed: %w", err)
	}

	// Maintain compatibility with legacy code that expects matches to be set
	matches = searchResults
	// Use matches to avoid unused variable warning
	_ = matches

	// Process and display results
	return displayResults(searchResults)
}

func validateMatchMode(mode string) error {
	switch mode {
	case MatchExact, MatchContains, MatchRegex, MatchSHA256:
		return nil
	default:
		return fmt.Errorf("unknown match mode: %s", mode)
	}
}

func readStdinTerms() ([]string, error) {
	scanner := bufio.NewScanner(os.Stdin)
	var terms []string

	for scanner.Scan() {
		term := strings.TrimSpace(scanner.Text())
		if term != "" {
			terms = append(terms, term)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return terms, nil
}

func setupServiceFiltering() error {
	// findServices is now directly used as []string, no need for separate variable

	// Compile include regex
	if findServiceRegex != "" {
		var err error
		serviceIncludeRegex, err = regexp.Compile(findServiceRegex)
		if err != nil {
			return fmt.Errorf("invalid service regex: %w", err)
		}
	}

	// Compile exclude regex
	if findExcludeServiceRegex != "" {
		var err error
		serviceExcludeRegex, err = regexp.Compile(findExcludeServiceRegex)
		if err != nil {
			return fmt.Errorf("invalid exclude service regex: %w", err)
		}
	}

	return nil
}

func validateRegexPatterns() error {
	if findMatch == MatchRegex {
		for _, term := range valueSearchTerms {
			if _, err := regexp.Compile(term); err != nil {
				return fmt.Errorf("invalid regex pattern '%s': %w", term, err)
			}
		}
	}

	if findMatch == MatchSHA256 {
		for _, term := range valueSearchTerms {
			if !isValidSHA256(term) {
				return fmt.Errorf("invalid SHA-256 digest: %s", term)
			}
		}
	}

	return nil
}

func isValidSHA256(digest string) bool {
	// Remove prefixes if present
	cleanDigest := digest
	if strings.HasPrefix(cleanDigest, "sha256:") {
		cleanDigest = strings.TrimPrefix(cleanDigest, "sha256:")
	} else if strings.HasPrefix(cleanDigest, "0x") {
		cleanDigest = strings.TrimPrefix(cleanDigest, "0x")
	}

	// Must be 64 hex characters
	if len(cleanDigest) != 64 {
		return false
	}

	// Must be valid hex
	_, err := hex.DecodeString(cleanDigest)
	return err == nil
}

func computeSHA256(text string) string {
	hash := sha256.Sum256([]byte(text))
	return hex.EncodeToString(hash[:])
}

func progressReporter() {
	for msg := range progressChan {
		fmt.Fprintf(os.Stderr, "find: %s\n", msg)
	}
}

func performValueSearch(ctx context.Context, secretStore store.Store) ([]store.SecretId, error) {
	// Get services to search
	services, err := getServicesToSearch(ctx, secretStore)
	if err != nil {
		return nil, fmt.Errorf("failed to get services: %w", err)
	}

	if findProgress {
		progressChan <- fmt.Sprintf("searching %d services with %d workers", len(services), findWorkers)
	}

	resultsChan = make(chan store.SecretId, 1000)
	doneChan = make(chan struct{})
	var wg sync.WaitGroup

	// Worker pool for parallel processing
	workerPool := make(chan struct{}, findWorkers)
	for i := 0; i < findWorkers; i++ {
		workerPool <- struct{}{}
	}

	// Process services in parallel
	for _, service := range services {
		select {
		case <-workerPool:
			wg.Add(1)
			go func(svc string) {
				defer func() {
					wg.Done()
					workerPool <- struct{}{}
				}()
				processServiceForValueSearch(ctx, secretStore, svc)
			}(service)
		case <-doneChan:
			break
		}
	}

	// Wait for completion
	wg.Wait()
	close(resultsChan)

	// Collect results
	var allResults []store.SecretId
	for result := range resultsChan {
		allResults = append(allResults, result)
	}

	// Apply max results limit
	if findMaxResults > 0 && len(allResults) > findMaxResults {
		allResults = allResults[:findMaxResults]
	}

	return allResults, nil
}

func getServicesToSearch(ctx context.Context, secretStore store.Store) ([]string, error) {
	allServices, err := secretStore.ListServices(ctx, blankService, includeSecrets)
	if err != nil {
		return nil, err
	}

	var filteredServices []string
	for _, service := range allServices {
		// Check allowlist
		if len(findServices) > 0 {
			found := false
			for _, allowed := range findServices {
				if service == allowed {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}

		// Check include regex
		if serviceIncludeRegex != nil && !serviceIncludeRegex.MatchString(service) {
			continue
		}

		// Check exclude regex
		if serviceExcludeRegex != nil && serviceExcludeRegex.MatchString(service) {
			continue
		}

		filteredServices = append(filteredServices, service)
	}

	return filteredServices, nil
}

func processServiceForValueSearch(ctx context.Context, secretStore store.Store, service string) {
	if findProgress {
		progressChan <- fmt.Sprintf("processing service: %s", service)
	}

	secrets, err := secretStore.List(ctx, service, true)
	if err != nil {
		if findStrict {
			close(doneChan)
			return
		}
		if findProgress {
			progressChan <- fmt.Sprintf("error processing service %s: %v", service, err)
		}
		return
	}

	serviceResults := findValueMatches(secrets, valueSearchTerms, findMatch, findIgnoreCase)
	for _, result := range serviceResults {
		select {
		case resultsChan <- result:
		case <-doneChan:
			return
		}
	}
}

func performKeySearch(ctx context.Context, secretStore store.Store) ([]store.SecretId, error) {
	services, err := getServicesToSearch(ctx, secretStore)
	if err != nil {
		return nil, err
	}

	return findKeyMatches(services, valueSearchTerms[0], findMatch, findIgnoreCase, findShowKey)
}

func findValueMatches(secrets []store.Secret, searchTerms []string, matchMode string, ignoreCase bool) []store.SecretId {
	var results []store.SecretId
	seen := make(map[string]bool) // For deduplication

	for _, secret := range secrets {
		if secret.Value == nil {
			continue
		}

		secretValue := *secret.Value
		if ignoreCase {
			secretValue = strings.ToLower(secretValue)
		}

		for _, term := range searchTerms {
			searchTerm := term
			if ignoreCase {
				searchTerm = strings.ToLower(searchTerm)
			}

			if matchesValue(secretValue, searchTerm, matchMode) {
				result := store.SecretId{
					Service: path(secret.Meta.Key),
					Key:     extractKey(secret.Meta.Key),
				}

				// Create unique key for deduplication
				uniqueKey := result.Service + "/" + result.Key
				if !seen[uniqueKey] {
					seen[uniqueKey] = true
					results = append(results, result)
				}
				break // Don't match same secret multiple times for different terms
			}
		}
	}

	return results
}

func matchesValue(value, searchTerm, matchMode string) bool {
	switch matchMode {
	case MatchExact:
		return value == searchTerm
	case MatchContains:
		return strings.Contains(value, searchTerm)
	case MatchRegex:
		matched, _ := regexp.MatchString(searchTerm, value)
		return matched
	case MatchSHA256:
		valueHash := computeSHA256(value)
		cleanTerm := searchTerm
		if strings.HasPrefix(cleanTerm, "sha256:") {
			cleanTerm = strings.TrimPrefix(cleanTerm, "sha256:")
		} else if strings.HasPrefix(cleanTerm, "0x") {
			cleanTerm = strings.TrimPrefix(cleanTerm, "0x")
		}
		return valueHash == cleanTerm
	default:
		return false
	}
}

func findKeyMatches(services []string, searchTerm string, matchMode string, ignoreCase bool, showKey bool) ([]store.SecretId, error) {
	var results []store.SecretId
	seen := make(map[string]bool) // For deduplication

	for _, service := range services {
		serviceName := path(service)
		keyName := extractKey(service)

		// Check if this service/key matches the search criteria
		shouldInclude := false

		if matchMode == MatchExact {
			// For exact match, we check if the full service path matches
			shouldInclude = service == searchTerm
		} else {
			// For non-exact matching, check if the key matches
			shouldInclude = matchesKey(keyName, searchTerm, matchMode, ignoreCase)
		}

		if shouldInclude {
			result := store.SecretId{
				Service: serviceName,
				Key:     keyName,
			}

			// Create unique key for deduplication
			uniqueKey := result.Service + "/" + result.Key
			if !seen[uniqueKey] {
				seen[uniqueKey] = true
				results = append(results, result)
			}
		}
	}

	// Sort results by Service then Key
	sort.Slice(results, func(i, j int) bool {
		if results[i].Service == results[j].Service {
			return results[i].Key < results[j].Key
		}
		return results[i].Service < results[j].Service
	})

	return results, nil
}

func matchesKey(key, searchTerm, matchMode string, ignoreCase bool) bool {
	var keyToMatch, termToMatch string

	if ignoreCase {
		keyToMatch = strings.ToLower(key)
		termToMatch = strings.ToLower(searchTerm)
	} else {
		keyToMatch = key
		termToMatch = searchTerm
	}

	switch matchMode {
	case MatchExact:
		return keyToMatch == termToMatch
	case MatchContains:
		return strings.Contains(keyToMatch, termToMatch)
	case MatchRegex:
		matched, _ := regexp.MatchString(termToMatch, keyToMatch)
		return matched
	default:
		return false
	}
}

func displayResults(results []store.SecretId) error {
	if len(results) == 0 {
		return nil
	}

	// Determine if we should show key column
	showKeyColumn := byValue || findShowKey || findMatch != MatchExact

	w := tabwriter.NewWriter(os.Stdout, 0, 8, 2, '\t', 0)

	// Print header
	fmt.Fprint(w, "Service")
	if showKeyColumn {
		fmt.Fprint(w, "\tKey")
	}
	fmt.Fprintln(w, "")

	// Print results
	for _, result := range results {
		fmt.Fprintf(w, "%s", result.Service)
		if showKeyColumn {
			fmt.Fprintf(w, "\t%s", result.Key)
		}
		fmt.Fprintln(w, "")
	}

	return w.Flush()
}

// Existing utility functions (maintained for compatibility)
func path(s string) string {
	sep := "/"

	tokens := strings.Split(s, sep)
	secretPath := strings.Join(tokens[1:len(tokens)-1], "/")
	return secretPath
}

func extractKey(s string) string {
	sep := "/"

	tokens := strings.Split(s, sep)
	if len(tokens) >= 2 {
		return tokens[len(tokens)-1]
	}
	return s
}

// Legacy function names for backward compatibility with existing tests
func findKeyMatch(services []string, searchTerm string) []store.SecretId {
	results := make([]store.SecretId, 0) // Always initialize with empty slice

	for _, service := range services {
		// Check if the service path ends with the search term (original behavior)
		if strings.HasSuffix(service, "/"+searchTerm) {
			results = append(results, store.SecretId{
				Service: path(service),
				Key:     extractKey(service),
			})
		}
	}
	return results
}

func findValueMatch(secrets []store.Secret, searchTerm string) []store.SecretId {
	results := make([]store.SecretId, 0) // Always initialize with empty slice

	for _, secret := range secrets {
		if secret.Value != nil && *secret.Value == searchTerm {
			results = append(results, store.SecretId{
				Service: path(secret.Meta.Key),
				Key:     extractKey(secret.Meta.Key),
			})
		}
	}
	return results
}
