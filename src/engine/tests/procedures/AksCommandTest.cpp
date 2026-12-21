// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "MockContext.h"

#include <AksCommand.h>
#include <gtest/gtest.h>

using namespace Kompli;
using ::testing::HasSubstr;
using ::testing::Return;

class AksCommandTest : public ::testing::Test
{
protected:
    MockContext context;
    IndicatorsTree indicators;

    void SetUp() override
    {
        indicators.Push("AksCommand");
    }
};

TEST_F(AksCommandTest, ExecutesFixedAzureReadCommand)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::NetworkPolicy;
    params.clusterName = "cluster-1";
    params.resourceGroup = "resource.group";
    params.pattern = "azure";
    EXPECT_CALL(context,
        ExecuteShellCommand("az aks show --resource-group resource.group --name cluster-1 --output json --query 'networkProfile.networkPolicy'"))
        .WillOnce(Return(Result<std::string>("azure")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, CniQueryReturnsOnlyNetworkConfiguration)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::CniPlugin;
    params.clusterName = "cluster-1";
    params.resourceGroup = "group-1";
    params.pattern = "azure";
    EXPECT_CALL(context, ExecuteShellCommand("az aks show --resource-group group-1 --name cluster-1 --output json --query "
                                             "'{networkPlugin:networkProfile.networkPlugin, networkPluginMode:networkProfile.networkPluginMode, "
                                             "networkDataplane:networkProfile.networkDataplane}'"))
        .WillOnce(Return(Result<std::string>("azure")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, RejectsShellMetacharactersWithoutExecution)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::NetworkPolicy;
    params.clusterName = "cluster; kubectl delete ns default";
    params.resourceGroup = "group";
    params.pattern = ".*";
    EXPECT_CALL(context, ExecuteShellCommand(testing::_)).Times(0);

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(result.Error().code, EINVAL);
}

TEST_F(AksCommandTest, KubeletUsesFixedGetRequest)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::Kubelet;
    params.nodeName = "node-1.example";
    params.pattern = "config";
    EXPECT_CALL(context, ExecuteShellCommand("kubectl get --raw '/api/v1/nodes/node-1.example/proxy/configz'"))
        .WillOnce(Return(Result<std::string>("config")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, RejectsNodePathInjectionWithoutExecution)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::Kubelet;
    params.nodeName = "node/../../apis/apps";
    params.pattern = ".*";
    EXPECT_CALL(context, ExecuteShellCommand(testing::_)).Times(0);

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(result.Error().code, EINVAL);
}

TEST_F(AksCommandTest, RejectsInvalidDnsNodeNameWithoutExecution)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::Kubelet;
    params.nodeName = "node.-invalid.example";
    params.pattern = ".*";
    EXPECT_CALL(context, ExecuteShellCommand(testing::_)).Times(0);

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(result.Error().code, EINVAL);
}

TEST_F(AksCommandTest, ServiceAccountUsesValidatedNames)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::ServiceAccount;
    params.serviceAccountName = "workload.identity";
    params.namespaceName = "application";
    params.pattern = "automountServiceAccountToken.*false";
    EXPECT_CALL(context, ExecuteShellCommand("kubectl get serviceaccount workload.identity --namespace application -o yaml"))
        .WillOnce(Return(Result<std::string>("automountServiceAccountToken: false")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, PodUsesValidatedNames)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::Pod;
    params.podName = "workload-0";
    params.namespaceName = "application";
    params.pattern = "automountServiceAccountToken.*false";
    EXPECT_CALL(context, ExecuteShellCommand("kubectl get pod workload-0 --namespace application -o yaml"))
        .WillOnce(Return(Result<std::string>("automountServiceAccountToken: false")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, RejectsKubernetesNameInjectionWithoutExecution)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::ServiceAccount;
    params.serviceAccountName = "default; kubectl delete namespace default";
    params.namespaceName = "default";
    params.pattern = ".*";
    EXPECT_CALL(context, ExecuteShellCommand(testing::_)).Times(0);

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(result.Error().code, EINVAL);
}

TEST_F(AksCommandTest, SecretsEnvironmentVariablesUsesFixedReadOnlyQuery)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::SecretsEnvironmentVariables;
    params.pattern = "secretKeyRef|envFrom|secretRef";
    params.matchMeansCompliant = false;
    EXPECT_CALL(context, ExecuteShellCommand("kubectl get pods --all-namespaces -o json")).WillOnce(Return(Result<std::string>("{\"items\":[]}")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, PrivateNodesUsesFixedAgentPoolQuery)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::PrivateNodes;
    params.clusterName = "cluster-1";
    params.resourceGroup = "group-1";
    params.pattern = "enableNodePublicIP.*false";
    EXPECT_CALL(context, ExecuteShellCommand("az aks show --resource-group group-1 --name cluster-1 --output json --query "
                                             "'agentPoolProfiles[].{nodePool:name,mode:mode,enableNodePublicIP:enableNodePublicIP}'"))
        .WillOnce(Return(Result<std::string>("[{\"enableNodePublicIP\":false}]")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, PrivateNodesRequiresEveryPoolToHaveNoPublicIp)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::PrivateNodes;
    params.clusterName = "cluster-1";
    params.resourceGroup = "group-1";
    params.pattern = "enableNodePublicIP.*false";
    EXPECT_CALL(context, ExecuteShellCommand("az aks show --resource-group group-1 --name cluster-1 --output json --query "
                                             "'agentPoolProfiles[].{nodePool:name,mode:mode,enableNodePublicIP:enableNodePublicIP}'"))
        .WillOnce(Return(Result<std::string>("[{\"nodePool\":\"system\",\"mode\":\"System\",\"enableNodePublicIP\":false},"
                                             "{\"nodePool\":\"user\",\"mode\":\"User\",\"enableNodePublicIP\":true}]")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::NonCompliant);
}

TEST_F(AksCommandTest, SupportsInvertedMatchWithoutShellingOutToGrep)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::GeneralPolicies;
    params.pattern = "^default$";
    params.matchMeansCompliant = false;
    EXPECT_CALL(context, ExecuteShellCommand("kubectl get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{\"\\n\"}{end}'"))
        .WillOnce(Return(Result<std::string>("kube-system\n")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, MatchesOutputOneLineAtATime)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::GeneralPolicies;
    params.pattern = "^default$";
    EXPECT_CALL(context, ExecuteShellCommand("kubectl get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{\"\\n\"}{end}'"))
        .WillOnce(Return(Result<std::string>("kube-system\ndefault\n")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, PodSecurityUsesFixedReadOnlyQuery)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::PodSecurityStandards;
    params.pattern = ".+";
    params.matchMeansCompliant = false;
    EXPECT_CALL(context, ExecuteShellCommand("kubectl get pods --all-namespaces -o json")).WillOnce(Return(Result<std::string>("{\"items\":[]}")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, PodSecurityFiltersUnsafeSettingsInProcess)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::PodSecurityStandards;
    params.pattern = "privileged=true";
    EXPECT_CALL(context, ExecuteShellCommand("kubectl get pods --all-namespaces -o json"))
        .WillOnce(Return(Result<std::string>("{\"items\":[{\"metadata\":{\"namespace\":\"default\",\"name\":\"unsafe\"},"
                                             "\"spec\":{\"containers\":[{\"name\":\"app\",\"securityContext\":{\"privileged\":true}}]}}]}")));

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_TRUE(result.HasValue());
    EXPECT_EQ(result.Value(), Status::Compliant);
}

TEST_F(AksCommandTest, RejectsOversizedPatternWithoutExecution)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::GeneralPolicies;
    params.pattern = std::string(1025, 'a');
    EXPECT_CALL(context, ExecuteShellCommand(testing::_)).Times(0);

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(result.Error().code, EINVAL);
}

TEST_F(AksCommandTest, RejectsInvalidRegexBeforeExecution)
{
    AksCommandParams params;
    params.operation = AksCommandOperation::GeneralPolicies;
    params.pattern = "[";
    EXPECT_CALL(context, ExecuteShellCommand(testing::_)).Times(0);

    auto result = AuditAksCommand(params, indicators, context);

    ASSERT_FALSE(result.HasValue());
    EXPECT_EQ(result.Error().code, EINVAL);
}
